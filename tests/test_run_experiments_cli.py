"""Прогін E1 та E4 через CLI на синтетичному фоні."""
import subprocess
import sys
from pathlib import Path

import pandas as pd

from tests.test_pipeline import background


def prepare(tmp_path):
    edges, windows = background(40)
    edges_path = tmp_path / "edges.parquet"
    windows_path = tmp_path / "windows.parquet"
    edges.to_parquet(edges_path, index=False)
    windows.to_parquet(windows_path, index=False)
    return edges_path, windows_path


def run_e4(tmp_path, edges_path, windows_path, dt_label: str) -> subprocess.CompletedProcess:
    cmd = [
        sys.executable, str(Path("scripts/run_experiments.py")),
        "--experiment", "E4",
        "--edges", str(edges_path),
        "--windows", str(windows_path),
        "--dt-label", dt_label,
        "--metrics-dir", str(tmp_path / "metrics"),
        "--figures-dir", str(tmp_path / "figures"),
    ]
    return subprocess.run(cmd, capture_output=True, text=True)


def test_e1_writes_metrics_and_figure(tmp_path):
    edges_path, windows_path = prepare(tmp_path)
    cmd = [
        sys.executable, str(Path("scripts/run_experiments.py")),
        "--experiment", "E1",
        "--edges", str(edges_path),
        "--windows", str(windows_path),
        "--victim", "192.168.10.50",
        "--scenarios", "S1,S2",
        "--n-bots-grid", "10,100",
        "--positions", "3",
        "--seeds", "0,1",
        "--dt-label", "30",
        "--metrics-dir", str(tmp_path / "metrics"),
        "--figures-dir", str(tmp_path / "figures"),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    table = pd.read_csv(tmp_path / "metrics" / "E1_w30.csv")
    assert {"scenario", "n_bots", "detector", "recall", "n_star", "dt_label"} <= set(table.columns)
    assert {"seed", "volume_ratio", "fpr_heldout", "k_from_threshold"} <= set(table.columns)
    assert sorted(table["seed"].unique()) == [0, 1]
    # два сценарії × дві сітки N × чотири детектори × два seed-и з команди вище
    assert len(table) == 2 * 2 * 4 * 2
    assert table["dt_label"].unique().tolist() == [30]
    assert (tmp_path / "figures" / "E1_w30.pdf").exists()


def test_e2_writes_metrics_for_every_detector(tmp_path):
    # E2 і E3 дають головні числа роботи, тож їх шлях теж має бути під тестом
    from specad.injection import config_for
    from specad.ipaddr import ip_to_int
    from specad.pipeline import compute_feature_table, inject_many

    edges, windows = background(40)
    victim = ip_to_int("192.168.10.50")
    clean = compute_feature_table(edges, windows)
    cfg = config_for("S1", n_bots=200, victim=victim)
    attacked_edges, attacked_windows, labels = inject_many(edges, windows, cfg, positions=[30])
    attacked = compute_feature_table(attacked_edges, attacked_windows, labels=labels)
    clean_path = tmp_path / "clean.parquet"
    attacked_path = tmp_path / "attacked.parquet"
    clean.to_parquet(clean_path, index=False)
    attacked.to_parquet(attacked_path, index=False)

    cmd = [
        sys.executable, str(Path("scripts/run_experiments.py")),
        "--experiment", "E2",
        "--normal-features", str(clean_path),
        "--features", str(attacked_path),
        "--metrics-dir", str(tmp_path / "metrics"),
        "--figures-dir", str(tmp_path / "figures"),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    table = pd.read_csv(tmp_path / "metrics" / "E2.csv")
    assert table["detector"].tolist() == ["D1", "D2", "B1", "B2"]
    assert {"precision", "recall", "f1", "fpr", "mean_delay_windows"} <= set(table.columns)
    assert (tmp_path / "figures" / "E2.pdf").exists()
    assert {"top1_accuracy", "top3_accuracy", "localized_windows"} <= set(table.columns)
    assert table["top1_accuracy"].iloc[0] == 1.0


def test_e3_covers_weight_ablations_and_leave_one_out(tmp_path):
    edges_path, windows_path = prepare(tmp_path)
    cmd = [
        sys.executable, str(Path("scripts/run_experiments.py")),
        "--experiment", "E3",
        "--edges", str(edges_path),
        "--windows", str(windows_path),
        "--victim", "192.168.10.50",
        "--scenarios", "S1",
        "--n-bots-grid", "10,100",
        "--positions", "3",
        "--dt-label", "30",
        "--metrics-dir", str(tmp_path / "metrics"),
        "--figures-dir", str(tmp_path / "figures"),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    table = pd.read_csv(tmp_path / "metrics" / "E3_w30.csv")
    assert set(table["ablation"]) == {"weight=bin", "weight=log", "weight=raw", "leave-one-out"}
    assert table["dt_label"].unique().tolist() == [30]
    assert (tmp_path / "figures" / "E3_w30.pdf").exists()


def test_e4_writes_cost_table_and_figure(tmp_path):
    edges_path, windows_path = prepare(tmp_path)
    cmd = [
        sys.executable, str(Path("scripts/run_experiments.py")),
        "--experiment", "E4",
        "--edges", str(edges_path),
        "--windows", str(windows_path),
        "--metrics-dir", str(tmp_path / "metrics"),
        "--figures-dir", str(tmp_path / "figures"),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    table = pd.read_csv(tmp_path / "metrics" / "E4.csv")
    assert len(table) == 40 and table["seconds"].min() > 0
    assert (tmp_path / "figures" / "E4.pdf").exists()


def test_window_length_label_goes_into_the_file_name(tmp_path):
    # інакше прогони для 10, 30 і 60 с затирали б один файл
    edges_path, windows_path = prepare(tmp_path)
    for dt_label in ("10", "60"):
        proc = run_e4(tmp_path, edges_path, windows_path, dt_label)
        assert proc.returncode == 0, proc.stderr
    names = sorted(path.name for path in (tmp_path / "metrics").iterdir())
    assert names == ["E4_w10.csv", "E4_w60.csv"]


def test_e3_figure_has_a_panel_per_scenario(tmp_path, monkeypatch):
    # S1, S2 і S4 при тому самому N — різні експерименти, тож їх не усереднюють в одну лінію
    from importlib.util import module_from_spec, spec_from_file_location

    script = Path(__file__).resolve().parents[1] / "scripts" / "run_experiments.py"
    spec = spec_from_file_location("run_experiments", script)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)

    figures = []
    real_subplots = module.plt.subplots

    def recording_subplots(*args, **kwargs):
        fig, axes = real_subplots(*args, **kwargs)
        figures.append(fig)
        return fig, axes

    monkeypatch.setattr(module.plt, "subplots", recording_subplots)
    rows = [
        {"scenario": scenario, "n_bots": n, "detector": "D1", "ablation": "weight=log", "recall": r}
        for scenario, r in (("S1", 1.0), ("S2", 0.0))
        for n in (10, 100)
    ]
    module.plot_e3(pd.DataFrame(rows), tmp_path / "e3.pdf")
    assert len(figures[0].axes) == 2
    assert [ax.get_title() for ax in figures[0].axes] == ["E3, сценарій S1", "E3, сценарій S2"]
