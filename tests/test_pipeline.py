"""Етап 2: агрегати ребер (+ інжекція) → таблиця ознак вікон."""
import subprocess
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from specad.features import FEATURE_NAMES
from specad.injection import config_for
from specad.ipaddr import ip_to_int
from specad.pipeline import compute_feature_table, inject_many, median_window_packets

VICTIM = ip_to_int("192.168.10.50")


def background(n_windows: int = 12) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Фон: у кожному вікні три ребра по 100 пакетів між чотирма адресами."""
    pairs = [("10.0.0.1", "10.0.0.2"), ("10.0.0.1", "192.168.10.50"), ("10.0.0.2", "10.0.0.3")]
    rows = []
    for wid in range(n_windows):
        for a, b in pairs:
            ia, ib = sorted((ip_to_int(a), ip_to_int(b)))
            rows.append((wid, 1000.0 + 30.0 * wid, ia, ib, 100, 60000))
    edges = pd.DataFrame(rows, columns=["window_id", "win_start_ts", "ip_a", "ip_b", "packets", "bytes"]).astype(
        {"window_id": "int32", "ip_a": "uint32", "ip_b": "uint32", "packets": "int32", "bytes": "int64"}
    )
    windows = pd.DataFrame(
        {
            "window_id": np.arange(n_windows, dtype=np.int32),
            "win_start_ts": 1000.0 + 30.0 * np.arange(n_windows),
            "packets": np.full(n_windows, 300, dtype=np.int64),
            "bytes": np.full(n_windows, 180000, dtype=np.int64),
            "n_nodes": np.full(n_windows, 4, dtype=np.int32),
            "n_edges": np.full(n_windows, 3, dtype=np.int32),
            "entropy_src": np.full(n_windows, 1.5),
            "entropy_dst": np.full(n_windows, 1.2),  # відрізняється від src навмисне
            "late_packets": np.zeros(n_windows, dtype=np.int32),
        }
    )
    return edges, windows


def test_median_window_packets_ignores_empty_windows():
    _, windows = background(5)
    windows["packets"] = [0, 100, 200, 300, 1000]
    # медіана непорожніх — 250: із нулем вийшло б 200, із середнім 400, із максимумом 1000
    assert median_window_packets(windows) == 250.0


def test_feature_table_has_one_row_per_window_with_all_columns():
    edges, windows = background()
    table = compute_feature_table(edges, windows, weight="log")
    assert len(table) == len(windows)
    for name in (*FEATURE_NAMES, "window_id", "win_start_ts", "packets", "entropy_src", "label", "weight"):
        assert name in table.columns
    assert table["label"].tolist() == [0] * len(windows)


def test_injection_raises_lambda1_in_injected_windows_only():
    edges, windows = background()
    cfg = config_for("S1", n_bots=300, victim=VICTIM)
    injected_edges, injected_windows, labels = inject_many(edges, windows, cfg, positions=[4])
    table = compute_feature_table(injected_edges, injected_windows, labels=labels)
    assert labels.tolist() == [0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0]
    attacked = table.loc[table["label"] == 1, "lambda1_bin"].to_numpy()
    clean = table.loc[table["label"] == 0, "lambda1_bin"].to_numpy()
    assert attacked.size == 1
    assert attacked[0] > 5 * clean.max()
    assert table.loc[table["label"] == 1, "victim_top1"].iloc[0] == VICTIM


def test_injection_into_several_positions_uses_different_botnets():
    edges, windows = background()
    cfg = config_for("S1", n_bots=20, victim=VICTIM)
    injected_edges, _, labels = inject_many(edges, windows, cfg, positions=[2, 7])
    assert labels.sum() == 2
    bots_first = set(injected_edges[injected_edges["window_id"] == 2]["ip_a"]) | set(
        injected_edges[injected_edges["window_id"] == 2]["ip_b"]
    )
    bots_second = set(injected_edges[injected_edges["window_id"] == 7]["ip_a"]) | set(
        injected_edges[injected_edges["window_id"] == 7]["ip_b"]
    )
    assert bots_first != bots_second


def test_empty_window_produces_zero_features():
    edges, windows = background(3)
    edges = edges[edges["window_id"] != 1]
    table = compute_feature_table(edges, windows)
    assert table.loc[1, "lambda1_bin"] == 0.0 and table.loc[1, "n_nodes"] == 0
    assert table.loc[1, "n_edges"] == 0  # з підсумку вікна тут було б 3


def test_weight_scheme_reaches_the_weighted_feature():
    # на цьому тримається абляція E3: якби weight ігнорувався, вона порівнювала б
    # три однакові набори ознак
    edges, windows = background()
    log_table = compute_feature_table(edges, windows, weight="log")
    raw_table = compute_feature_table(edges, windows, weight="raw")
    assert log_table["weight"].iloc[0] == "log" and raw_table["weight"].iloc[0] == "raw"
    assert raw_table["lambda1_w"].iloc[0] > 10 * log_table["lambda1_w"].iloc[0]
    assert np.isclose(log_table["lambda1_bin"].iloc[0], raw_table["lambda1_bin"].iloc[0])


def test_longer_attack_labels_every_affected_window():
    edges, windows = background()
    cfg = config_for("S1", n_bots=50, victim=VICTIM, duration=3)
    _, _, labels = inject_many(edges, windows, cfg, positions=[2])
    assert labels.tolist() == [0, 0, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0]


def test_feature_table_dtypes_match_the_contract():
    edges, windows = background(3)
    table = compute_feature_table(edges, windows, labels=np.zeros(3, dtype=np.int8))
    assert str(table["window_id"].dtype) == "int32"
    assert str(table["victim_top1"].dtype) == "uint32"
    assert str(table["label"].dtype) == "int8"
    assert str(table["n_nodes"].dtype) == "int32" and str(table["n_edges"].dtype) == "int32"


def test_cli_writes_feature_parquet(tmp_path):
    edges, windows = background()
    edges_path = tmp_path / "edges.parquet"
    windows_path = tmp_path / "windows.parquet"
    out_path = tmp_path / "features.parquet"
    edges.to_parquet(edges_path, index=False)
    windows.to_parquet(windows_path, index=False)
    cmd = [
        sys.executable, str(Path("scripts/compute_features.py")),
        "--edges", str(edges_path),
        "--windows", str(windows_path),
        "--out", str(out_path),
        "--weight", "log",
        "--inject", "S1",
        "--n-bots", "200",
        "--victim", "192.168.10.50",
        "--positions", "3",
        "--seed", "0",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    table = pd.read_parquet(out_path)
    assert len(table) == len(windows)
    assert table["label"].sum() == 3
    assert table["scenario"].iloc[0] == "S1" and table["n_bots"].iloc[0] == 200
    assert table.loc[table["label"] == 1, "lambda1_bin"].min() > table.loc[table["label"] == 0, "lambda1_bin"].max()


def test_only_windows_computes_a_subset():
    edges, windows = background(6)
    table = compute_feature_table(edges, windows, only_windows=[1, 4])
    assert table["window_id"].tolist() == [1, 4]


def test_patched_feature_table_matches_a_full_recompute():
    # це та сама таблиця, що й при повному перерахунку, лише дешевша:
    # інакше оптимізація тихо змінювала б числа експерименту
    from specad.pipeline import feature_table_with_injection

    edges, windows = background(20)
    clean = compute_feature_table(edges, windows)
    cfg = config_for("S1", n_bots=30, victim=VICTIM)
    patched = feature_table_with_injection(clean, edges, windows, cfg, positions=[5, 9])
    full_edges, full_windows, labels = inject_many(edges, windows, cfg, positions=[5, 9])
    full = compute_feature_table(full_edges, full_windows, labels=labels)
    pd.testing.assert_frame_equal(patched[full.columns], full)


def test_cli_records_every_parameter_that_shapes_the_numbers(tmp_path):
    edges, windows = background()
    edges_path, windows_path = tmp_path / "e.parquet", tmp_path / "w.parquet"
    out_path = tmp_path / "features.parquet"
    edges.to_parquet(edges_path, index=False)
    windows.to_parquet(windows_path, index=False)
    cmd = [
        sys.executable, str(Path("scripts/compute_features.py")),
        "--edges", str(edges_path), "--windows", str(windows_path), "--out", str(out_path),
        "--inject", "S1", "--n-bots", "50", "--victim", "192.168.10.50",
        "--positions", "2", "--duration", "2", "--seed", "7", "--dt", "30",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    table = pd.read_parquet(out_path)
    row = table.iloc[0]
    assert row["seed"] == 7 and row["duration"] == 2 and row["positions"] == 2
    assert row["dt"] == 30.0 and row["bytes_per_packet"] == 500
    assert np.isnan(row["tz_offset"])  # інжекція, реального зсуву тут немає


def test_real_labelling_requires_a_measured_offset(tmp_path):
    edges, windows = background()
    edges_path, windows_path = tmp_path / "e.parquet", tmp_path / "w.parquet"
    edges.to_parquet(edges_path, index=False)
    windows.to_parquet(windows_path, index=False)
    cmd = [
        sys.executable, str(Path("scripts/compute_features.py")),
        "--edges", str(edges_path), "--windows", str(windows_path),
        "--out", str(tmp_path / "f.parquet"), "--day", "friday",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    # зсув вимірюють, а не вгадують, тож без нього розмітка реального дня не робиться
    assert proc.returncode == 2 and "--tz-offset" in proc.stderr


def test_label_length_mismatch_is_rejected():
    edges, windows = background(5)
    with pytest.raises(ValueError, match="міток"):
        compute_feature_table(edges, windows, labels=np.zeros(3, dtype=np.int8))


def test_victim_top3_is_stored_as_a_list_column(tmp_path):
    edges, windows = background(3)
    path = tmp_path / "f.parquet"
    compute_feature_table(edges, windows).to_parquet(path, index=False)
    import pyarrow.parquet as pq

    field = pq.read_schema(path).field("victim_top3")
    assert str(field.type) == "list<element: int64>"


def test_injection_run_on_a_dataset_day_does_not_need_a_tz_offset(tmp_path):
    # зсув потрібен лише для розмітки реальних атак; інжекція його не використовує
    edges, windows = background()
    edges_path, windows_path = tmp_path / "e.parquet", tmp_path / "w.parquet"
    out_path = tmp_path / "f.parquet"
    edges.to_parquet(edges_path, index=False)
    windows.to_parquet(windows_path, index=False)
    cmd = [
        sys.executable, str(Path("scripts/compute_features.py")),
        "--edges", str(edges_path), "--windows", str(windows_path), "--out", str(out_path),
        "--day", "friday", "--inject", "S1", "--n-bots", "50", "--positions", "2",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    table = pd.read_parquet(out_path)
    assert (table["scenario"] == "S1").all() and table["label"].sum() == 2
    assert np.isnan(table["tz_offset"]).all()


def test_recorded_window_length_must_match_the_data(tmp_path):
    # файл із вікнами по 60 с, прогнаний із типовим --dt 30, записував би dt = 30.0
    edges, windows = background(6)
    windows["win_start_ts"] = 1000.0 + 60.0 * np.arange(6)
    edges_path, windows_path = tmp_path / "e.parquet", tmp_path / "w.parquet"
    edges.to_parquet(edges_path, index=False)
    windows.to_parquet(windows_path, index=False)
    cmd = [
        sys.executable, str(Path("scripts/compute_features.py")),
        "--edges", str(edges_path), "--windows", str(windows_path),
        "--out", str(tmp_path / "f.parquet"), "--dt", "30",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    assert proc.returncode == 2 and "--dt" in proc.stderr


def test_realized_packets_per_bot_is_recorded(tmp_path):
    edges, windows = background()
    edges_path, windows_path = tmp_path / "e.parquet", tmp_path / "w.parquet"
    out_path = tmp_path / "f.parquet"
    edges.to_parquet(edges_path, index=False)
    windows.to_parquet(windows_path, index=False)
    cmd = [
        sys.executable, str(Path("scripts/compute_features.py")),
        "--edges", str(edges_path), "--windows", str(windows_path), "--out", str(out_path),
        "--inject", "S2", "--n-bots", "500", "--victim", "192.168.10.50",
        "--positions", "2", "--dt", "30",
    ]
    assert subprocess.run(cmd, capture_output=True, text=True).returncode == 0
    table = pd.read_parquet(out_path)
    # 500 ботів при медіані 300 пакетів: бюджет обсягу менший за межу «один пакет на бота»
    assert table["packets_per_bot"].iloc[0] == 1


def test_benign_surges_are_added_without_labels():
    from specad.injection import SurgeConfig
    from specad.pipeline import add_benign_surges

    edges, windows = background(20)
    cfg = SurgeConfig(n_clients=100, n_servers=10, packets_per_client=3)
    out_edges, out_windows, surge_mask = add_benign_surges(edges, windows, cfg, positions=[4, 11])
    assert surge_mask.sum() == 2 and surge_mask.dtype == np.bool_
    assert out_windows.loc[4, "packets"] > windows.loc[4, "packets"]
    assert out_windows.loc[5, "packets"] == windows.loc[5, "packets"]
    # спалах не є атакою: мітки лишаються нульовими
    table = compute_feature_table(out_edges, out_windows)
    assert table["label"].sum() == 0
    assert table.loc[4, "n_edges"] > table.loc[5, "n_edges"]


def test_benign_surge_window_summary_matches_the_edges():
    from specad.injection import SurgeConfig
    from specad.pipeline import add_benign_surges

    edges, windows = background(20)
    cfg = SurgeConfig(n_clients=100, n_servers=10, packets_per_client=3, bytes_per_packet=400)
    out_edges, out_windows, mask = add_benign_surges(edges, windows, cfg, positions=[7])
    part = out_edges[out_edges["window_id"] == 7]
    # підсумки вікна описують той самий граф, що бачать ознаки, а не лічильник доданого
    assert out_windows.loc[7, "n_edges"] == len(part) == 3 + 100
    assert out_windows.loc[7, "n_nodes"] == len(set(part["ip_a"]) | set(part["ip_b"])) == 4 + 110
    assert out_windows.loc[7, "packets"] == 300 + 100 * 3
    assert out_windows.loc[7, "bytes"] == 180000 + 100 * 3 * 400
    # ентропії за адресами джерела й отримувача з агрегатів ребер не відновлюються
    assert np.isnan(out_windows.loc[7, "entropy_src"]) and np.isnan(out_windows.loc[7, "entropy_dst"])
    # решта вікон не зачеплена
    assert not np.isnan(out_windows.loc[6, "entropy_src"])
    assert mask.nonzero()[0].tolist() == [7]
    # ребра незачеплених вікон лишаються тими самими
    pd.testing.assert_frame_equal(
        out_edges[out_edges["window_id"] != 7].reset_index(drop=True),
        edges[edges["window_id"] != 7].reset_index(drop=True),
    )


def test_benign_surge_refuses_an_unknown_window():
    from specad.injection import SurgeConfig
    from specad.pipeline import add_benign_surges

    edges, windows = background(10)
    with pytest.raises(ValueError, match="вікна 99"):
        add_benign_surges(edges, windows, SurgeConfig(n_clients=10, n_servers=2), positions=[99])


def test_surge_on_busy_servers_raises_their_degree():
    from specad.injection import SurgeConfig
    from specad.pipeline import add_benign_surges

    edges, windows = background(20)
    busy = np.array([edges["ip_b"].iloc[0]], dtype=np.uint32)
    cfg = SurgeConfig(n_clients=40, n_servers=1)
    out_edges, _, mask = add_benign_surges(edges, windows, cfg, positions=[6], targets=busy)
    part = out_edges[out_edges["window_id"] == 6]
    touching = ((part["ip_a"] == busy[0]) | (part["ip_b"] == busy[0])).sum()
    assert touching >= 40  # спалах сів саме на наявний сервер
    assert mask.sum() == 1


def test_surge_clients_may_repeat_across_windows():
    # кожне вікно — окремий граф, тож один і той самий клієнт у різних вікнах нічого не ламає;
    # інакше спалах із N = 5000 у кількох вікнах вичерпав би діапазон 172.16.0.0/16
    from specad.injection import SurgeConfig
    from specad.pipeline import add_benign_surges

    edges, windows = background(20)
    busy = np.array([edges["ip_b"].iloc[0]], dtype=np.uint32)
    cfg = SurgeConfig(n_clients=30000, n_servers=1)
    out_edges, _, mask = add_benign_surges(edges, windows, cfg, positions=[2, 5, 9], targets=busy)
    assert mask.sum() == 3
    assert len(out_edges) == len(edges) + 3 * 30000


def test_coordinated_blocks_are_labelled_as_attacks():
    from specad.injection import BlockConfig
    from specad.pipeline import add_coordinated_blocks

    edges, windows = background(20)
    cfg = BlockConfig(n_sources=8, n_targets=8)
    out_edges, out_windows, labels = add_coordinated_blocks(edges, windows, cfg, positions=[5, 12])
    assert labels.sum() == 2 and labels.dtype == np.int8
    assert out_windows.loc[5, "n_edges"] == windows.loc[5, "n_edges"] + 64
    table = compute_feature_table(out_edges, out_windows, labels=labels)
    assert table.loc[5, "lambda1_bin"] > 3 * table.loc[6, "lambda1_bin"]
    assert table.loc[5, "max_degree"] == 8


def test_coordinated_block_window_summary_matches_the_edges():
    from specad.injection import BlockConfig
    from specad.pipeline import add_coordinated_blocks

    edges, windows = background(20)
    cfg = BlockConfig(n_sources=5, n_targets=6, packets_per_edge=3, bytes_per_packet=400)
    out_edges, out_windows, labels = add_coordinated_blocks(edges, windows, cfg, positions=[7])
    part = out_edges[out_edges["window_id"] == 7]
    assert out_windows.loc[7, "n_edges"] == len(part) == 3 + 30
    assert out_windows.loc[7, "n_nodes"] == len(set(part["ip_a"]) | set(part["ip_b"])) == 4 + 11
    assert out_windows.loc[7, "packets"] == 300 + 5 * 6 * 3
    assert out_windows.loc[7, "bytes"] == 180000 + 5 * 6 * 3 * 400
    assert np.isnan(out_windows.loc[7, "entropy_src"]) and np.isnan(out_windows.loc[7, "entropy_dst"])
    assert not np.isnan(out_windows.loc[6, "entropy_src"])
    assert labels.nonzero()[0].tolist() == [7]
    pd.testing.assert_frame_equal(
        out_edges[out_edges["window_id"] != 7].reset_index(drop=True),
        edges[edges["window_id"] != 7].reset_index(drop=True),
    )


def test_coordinated_block_refuses_an_unknown_window():
    from specad.injection import BlockConfig
    from specad.pipeline import add_coordinated_blocks

    edges, windows = background(10)
    with pytest.raises(ValueError, match="вікна 99"):
        add_coordinated_blocks(edges, windows, BlockConfig(n_sources=3, n_targets=3), positions=[99])
