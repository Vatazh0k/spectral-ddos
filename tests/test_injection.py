"""Синтетична інжекція DDoS на рівні агрегатів ребер вікна."""
from dataclasses import replace

import numpy as np
import pandas as pd
import pytest

from specad.injection import (
    SCENARIO_DEFAULTS,
    bot_ips,
    choose_start_windows,
    config_for,
    inject,
    position_seed,
)
from specad.ipaddr import ip_to_int
from specad.pipeline import inject_many

VICTIM = ip_to_int("192.168.10.50")


def background(n_windows: int = 10) -> pd.DataFrame:
    """Простий фон: у кожному вікні одне ребро 10.0.0.1 ↔ жертва на 100 пакетів."""
    a = min(ip_to_int("10.0.0.1"), VICTIM)
    b = max(ip_to_int("10.0.0.1"), VICTIM)
    return pd.DataFrame(
        {
            "window_id": np.arange(n_windows, dtype=np.int32),
            "win_start_ts": 1000.0 + 30.0 * np.arange(n_windows),
            "ip_a": np.full(n_windows, a, dtype=np.uint32),
            "ip_b": np.full(n_windows, b, dtype=np.uint32),
            "packets": np.full(n_windows, 100, dtype=np.int32),
            "bytes": np.full(n_windows, 60000, dtype=np.int64),
        }
    )


def windows_for(edges: pd.DataFrame) -> pd.DataFrame:
    """Підсумки вікон, що відповідають фоновим ребрам із background()."""
    ids = np.sort(edges["window_id"].unique())
    n = len(ids)
    return pd.DataFrame(
        {
            "window_id": ids.astype(np.int32),
            "win_start_ts": 1000.0 + 30.0 * ids,
            "packets": np.full(n, 100, dtype=np.int64),
            "bytes": np.full(n, 60000, dtype=np.int64),
            "n_nodes": np.full(n, 2, dtype=np.int32),
            "n_edges": np.full(n, 1, dtype=np.int32),
            "entropy_src": np.full(n, 1.0),
            "entropy_dst": np.full(n, 1.0),
            "late_packets": np.zeros(n, dtype=np.int32),
            "self_loop_packets": np.zeros(n, dtype=np.int32),
        }
    )


def test_bot_ips_are_unique_and_outside_background():
    exclude = {ip_to_int("198.18.0.7")}
    ips = bot_ips(500, seed=0, exclude=exclude)
    assert ips.size == 500
    assert len(set(ips.tolist())) == 500
    assert ip_to_int("198.18.0.7") not in set(ips.tolist())
    lo, hi = ip_to_int("198.18.0.0"), ip_to_int("198.19.255.255")
    assert all(lo <= int(ip) <= hi for ip in ips)


def test_bot_ips_are_reproducible():
    assert bot_ips(50, seed=7, exclude=set()).tolist() == bot_ips(50, seed=7, exclude=set()).tolist()
    assert bot_ips(50, seed=7, exclude=set()).tolist() != bot_ips(50, seed=8, exclude=set()).tolist()


def test_inject_adds_one_edge_per_bot_in_each_affected_window():
    cfg = config_for("S1", n_bots=40, victim=VICTIM, duration=2)
    out, _ = inject(background(), windows_for(background()), cfg, start_window=3, median_packets=100.0)
    added = out[out["ip_a"].isin(bot_ips(40, cfg.seed, set())) | out["ip_b"].isin(bot_ips(40, cfg.seed, set()))]
    assert sorted(added["window_id"].unique().tolist()) == [3, 4]
    assert len(added) == 80
    assert len(out) == len(background()) + 80


def test_injected_volume_follows_volume_ratio():
    cfg = config_for("S1", n_bots=20, victim=VICTIM, volume_ratio=2.0)
    out, _ = inject(background(), windows_for(background()), cfg, start_window=0, median_packets=100.0)
    extra = out[out["window_id"] == 0]["packets"].sum() - 100
    assert 0.8 * 200 <= extra <= 1.2 * 200


def test_stealth_scenario_adds_little_volume_but_many_nodes():
    # медіана фону тут велика, інакше 200 ботів по одному пакету самі собою дають обсяг
    # більший за 0.2× медіани: менше ніж один пакет на бота не буває
    cfg = config_for("S2", n_bots=200, victim=VICTIM)
    out, _ = inject(background(), windows_for(background()), cfg, start_window=0, median_packets=100_000.0)
    w0 = out[out["window_id"] == 0]
    assert len(w0) == 201
    added = w0["packets"].sum() - 100
    assert added <= 0.2 * 100_000  # обсяг у межах сценарію S2
    assert added >= 200  # але кожен бот дає хоча б один пакет

def test_spoofed_scenario_gives_one_or_two_packets_per_bot():
    cfg = config_for("S4", n_bots=1000, victim=VICTIM)
    out, _ = inject(background(), windows_for(background()), cfg, start_window=0, median_packets=100.0)
    injected = out[(out["window_id"] == 0) & (out["packets"] <= 2)]
    assert len(injected) == 1000
    assert injected["packets"].max() <= 2


def test_canonical_edge_order_is_preserved():
    cfg = config_for("S1", n_bots=10, victim=VICTIM)
    out, _ = inject(background(), windows_for(background()), cfg, start_window=1, median_packets=100.0)
    assert (out["ip_a"] < out["ip_b"]).all()
    assert str(out["ip_a"].dtype) == "uint32" and str(out["packets"].dtype) == "int32"


def test_choose_start_windows_is_reproducible_and_fits_inside_the_day():
    windows = pd.DataFrame({"window_id": np.arange(100, dtype=np.int32)})
    first = choose_start_windows(windows, n_positions=20, duration=3, seed=0)
    assert first == choose_start_windows(windows, n_positions=20, duration=3, seed=0)
    assert len(first) == 20 and len(set(first)) == 20
    assert max(first) <= 97


def test_unknown_scenario_is_rejected():
    with pytest.raises(ValueError):
        config_for("S9", n_bots=10, victim=VICTIM)
    assert set(SCENARIO_DEFAULTS) == {"S1", "S2", "S3", "S4"}


def test_s3_demands_a_single_source():
    with pytest.raises(ValueError, match="одного джерела"):
        config_for("S3", n_bots=50, victim=VICTIM)
    assert config_for("S3", n_bots=1, victim=VICTIM).n_bots == 1


def test_packet_cap_of_a_scenario_actually_binds():
    # за медіани 10000 без обмеження вийшло б 5 пакетів на бота, але S4 дозволяє 2
    cfg = config_for("S4", n_bots=1000, victim=VICTIM)
    out, _ = inject(background(), windows_for(background()), cfg, start_window=0, median_packets=10_000.0)
    injected = out[(out["window_id"] == 0) & (out["packets"] != 100)]
    assert len(injected) == 1000
    assert injected["packets"].unique().tolist() == [2]


def test_bots_never_collide_with_background_addresses():
    planned = bot_ips(20, seed=0, exclude=set())
    collider = int(planned[0])
    extra = pd.DataFrame(
        {
            "window_id": np.array([0], dtype=np.int32),
            "win_start_ts": np.array([1000.0]),
            "ip_a": np.array([min(collider, VICTIM)], dtype=np.uint32),
            "ip_b": np.array([max(collider, VICTIM)], dtype=np.uint32),
            "packets": np.array([1], dtype=np.int32),
            "bytes": np.array([60], dtype=np.int64),
        }
    )
    edges = pd.concat([background(), extra], ignore_index=True)
    cfg = config_for("S1", n_bots=20, victim=VICTIM)
    out, _ = inject(edges, windows_for(background()), cfg, start_window=0, median_packets=100.0)
    injected = out[(out["window_id"] == 0) & (out["packets"] != 100) & (out["packets"] != 1)]
    bots = set(injected["ip_a"]) | set(injected["ip_b"])
    assert collider not in bots - {VICTIM}


def test_choose_start_windows_uses_the_last_usable_window():
    windows = pd.DataFrame({"window_id": np.arange(100, dtype=np.int32)})
    picked = choose_start_windows(windows, n_positions=98, duration=3, seed=0)
    assert max(picked) == 97 and len(picked) == 98


def test_injection_updates_the_window_summary():
    # без цього базові методи за обсягом не бачили б синтетичної атаки взагалі
    edges_df = background()
    windows = windows_for(background())
    cfg = config_for("S1", n_bots=40, victim=VICTIM)
    out_edges, out_windows, _ = inject_many(edges_df, windows, cfg, [3])
    before = windows.loc[windows["window_id"] == 3].iloc[0]
    after = out_windows.loc[out_windows["window_id"] == 3].iloc[0]
    added_packets = out_edges[(out_edges["window_id"] == 3) & (out_edges["packets"] != 100)]["packets"].sum()
    assert after["packets"] == before["packets"] + added_packets
    assert after["bytes"] > before["bytes"]
    assert after["n_nodes"] == before["n_nodes"] + cfg.n_bots  # жертва вже була вершиною
    assert after["n_edges"] == before["n_edges"] + cfg.n_bots
    # ентропії за адресами після інжекції невідомі, і ми цього не приховуємо
    assert np.isnan(after["entropy_src"]) and np.isnan(after["entropy_dst"])
    # неторкнуті вікна лишаються як були
    untouched = out_windows.loc[out_windows["window_id"] == 4].iloc[0]
    assert untouched["packets"] == before["packets"]
    assert not np.isnan(untouched["entropy_src"])


def test_injection_into_a_window_without_edges_works():
    # реальний день має простої, а вікно без фону — це найчистіша зірка
    edges_df = background()
    windows = windows_for(background())
    edges_df = edges_df[edges_df["window_id"] != 5]
    # підсумок порожнього вікна теж порожній, інакше фікстура суперечила б сама собі
    windows.loc[windows["window_id"] == 5, ["packets", "bytes", "n_nodes", "n_edges"]] = 0
    cfg = config_for("S1", n_bots=20, victim=VICTIM)
    out_edges, out_windows, _ = inject_many(edges_df, windows, cfg, [5])
    injected = out_edges[out_edges["window_id"] == 5]
    assert len(injected) == 20
    assert injected["win_start_ts"].unique().tolist() == [windows.loc[5, "win_start_ts"]]
    assert out_windows.loc[5, "n_edges"] == 20
    assert out_windows.loc[5, "n_nodes"] == 21  # 20 ботів і жертва


def test_positions_of_different_seeds_use_different_botnets():
    # seed позиції мусить залежати від обох чисел: інакше seed 0 з позицією 1 і seed 1 з
    # позицією 0 давали б той самий ботнет, і повтори в E1 були б корельовані
    edges = background()
    windows = windows_for(background())
    first, _, _ = inject_many(edges, windows, config_for("S1", n_bots=10, victim=VICTIM, seed=0), [1, 2])
    second, _, _ = inject_many(edges, windows, config_for("S1", n_bots=10, victim=VICTIM, seed=1), [1, 2])

    def bots_in(frame, wid):
        part = frame[(frame["window_id"] == wid) & (frame["packets"] != 100)]
        return set(part["ip_a"]) | set(part["ip_b"])

    assert bots_in(first, 2) != bots_in(second, 1)
    assert bots_in(first, 1) != bots_in(first, 2)


def test_bot_ips_refuses_instead_of_looping_forever():
    # діапазон 198.18.0.0/15 має 131072 адреси; запит понад це мусить дати помилку,
    # а не нескінченний цикл
    with pytest.raises(ValueError, match="діапазон"):
        bot_ips(200_000, seed=0, exclude=set())


def test_inject_many_equals_calling_inject_per_position():
    # робочий шлях — inject_many; ця перевірка не дає їм розійтися
    edges_df = background()
    windows = windows_for(background())
    cfg = config_for("S1", n_bots=15, victim=VICTIM, seed=4)
    many_edges, many_windows, labels = inject_many(edges_df, windows, cfg, [2, 6])

    step_edges, step_windows = edges_df, windows
    for i, start in enumerate([2, 6]):
        step_edges, step_windows = inject(
            step_edges,
            step_windows,
            replace(cfg, seed=position_seed(cfg.seed, i)),
            start_window=start,
            median_packets=100.0,
        )
    pd.testing.assert_frame_equal(many_edges, step_edges)
    pd.testing.assert_frame_equal(many_windows, step_windows)
    assert labels.sum() == 2


def test_surge_adds_many_nodes_without_concentrating_them():
    # доброякісний спалах мусить додавати обсяг і вершини, але не хаб: саме цим він
    # відрізняється від атаки, і саме це має розрізняти спектр
    from specad.injection import SurgeConfig, surge_frame
    from specad.features import window_features

    cfg = SurgeConfig(n_clients=300, n_servers=30, packets_per_client=4)
    clients = np.array([ip_to_int(f"172.16.{i // 256}.{i % 256}") for i in range(300)], dtype=np.uint32)
    servers = np.array([ip_to_int(f"10.1.0.{i + 1}") for i in range(30)], dtype=np.uint32)
    frame = surge_frame(cfg, wid=0, win_start_ts=1000.0, clients=clients, servers=servers)
    assert len(frame) == 300
    assert (frame["ip_a"] < frame["ip_b"]).all()

    surge = window_features(frame)
    star = window_features(
        pd.DataFrame(
            {
                "ip_a": np.minimum(clients, np.uint32(VICTIM)),
                "ip_b": np.maximum(clients, np.uint32(VICTIM)),
                "packets": np.full(300, 4, dtype=np.int32),
            }
        )
    )
    # однакова кількість ребер, різна концентрація
    assert surge["n_edges"] == star["n_edges"] == 300
    assert surge["max_degree"] < 0.2 * star["max_degree"]
    assert surge["lambda1_bin"] < 0.4 * star["lambda1_bin"]
    assert surge["ipr_v1"] < 0.5 * star["ipr_v1"]


def test_surge_addresses_are_distinct_reproducible_and_refuse_overflow():
    from specad.injection import SURGE_CLIENT_NET, SURGE_CLIENT_SIZE, SurgeConfig, surge_addresses

    cfg = SurgeConfig(n_clients=200, n_servers=20, seed=3)
    clients, servers = surge_addresses(cfg, exclude=set())
    again = surge_addresses(cfg, exclude=set())
    assert len(set(clients.tolist()) | set(servers.tolist())) == 220
    assert np.array_equal(clients, again[0]) and np.array_equal(servers, again[1])
    low, high = SURGE_CLIENT_NET, SURGE_CLIENT_NET + SURGE_CLIENT_SIZE
    assert all(low <= int(ip) < high for ip in (*clients, *servers))
    # зайняті адреси не повторюються
    taken = set(clients.tolist()[:50])
    other, _ = surge_addresses(cfg, exclude=taken)
    assert not taken & set(other.tolist())
    # діапазон скінченний: запит понад нього мусить дати помилку, а не нескінченний цикл
    with pytest.raises(ValueError, match="діапазон"):
        surge_addresses(SurgeConfig(n_clients=SURGE_CLIENT_SIZE, n_servers=1), exclude=set())


def test_surge_can_target_existing_servers():
    # справжній наплив клієнтів іде на наявні сервери, а не на свіжі вигадані адреси:
    # інакше спалах утворює ліс роз'єднаних зірок, якого жодна концентраційна ознака не бачить
    from specad.injection import SurgeConfig, surge_addresses

    cfg = SurgeConfig(n_clients=50, n_servers=3)
    targets = np.array([ip_to_int("10.0.0.7"), ip_to_int("10.0.0.8"), ip_to_int("10.0.0.9")], dtype=np.uint32)
    clients, servers = surge_addresses(cfg, exclude=set(), targets=targets)
    assert len(clients) == 50
    assert set(servers.tolist()) == set(targets.tolist())
    # без targets поведінка попередня: сервери беруться з того ж діапазону, що й клієнти
    _, fresh = surge_addresses(cfg, exclude=set())
    assert not set(fresh.tolist()) & set(targets.tolist())


def test_surge_targets_may_be_fewer_than_servers_but_not_empty():
    from specad.injection import SurgeConfig, surge_addresses

    cfg = SurgeConfig(n_clients=20, n_servers=5)
    one = np.array([ip_to_int("10.0.0.7")], dtype=np.uint32)
    _, servers = surge_addresses(cfg, exclude=set(), targets=one)
    assert servers.tolist() == one.tolist()  # фон має менше вузлів, ніж просить спалах
    with pytest.raises(ValueError, match="цілей"):
        surge_addresses(cfg, exclude=set(), targets=np.array([], dtype=np.uint32))
    # клієнти не збігаються з цілями, навіть якщо ціль лежить у діапазоні клієнтів
    inside = np.array([ip_to_int("172.16.0.5")], dtype=np.uint32)
    clients, _ = surge_addresses(SurgeConfig(n_clients=65535, n_servers=1), exclude=set(), targets=inside)
    assert int(inside[0]) not in set(clients.tolist())


def test_block_is_dense_but_not_branched():
    # у цьому й суть сценарію: степінь кожної вершини лише k, а λ₁ повного
    # двочасткового графа K(k,k) дорівнює k — тож спектр бачить те, чого не бачить степінь
    from specad.features import window_features
    from specad.injection import BlockConfig, block_addresses, block_frame
    from tests.test_features import star_edges

    k = 12
    cfg = BlockConfig(n_sources=k, n_targets=k)
    sources, targets = block_addresses(cfg, exclude=set())
    frame = block_frame(cfg, wid=0, win_start_ts=1000.0, sources=sources, targets=targets)
    assert len(frame) == k * k
    assert (frame["ip_a"] < frame["ip_b"]).all()

    f = window_features(frame)
    assert f["n_nodes"] == 2 * k
    assert f["max_degree"] == k
    assert np.isclose(f["lambda1_bin"], k, rtol=1e-6)
    # порівняння за кількістю вершин, а не ребер: зірка з тією самою кількістю вершин має
    # удвічі більший степінь, але втричі меншу λ₁ — рівно те, що й розрізняє два методи.
    # (За однакової кількості ребер λ₁ збіглися б: зірка з k² ребер теж має λ₁ = k.)
    star = window_features(star_edges(2 * k - 1))
    assert star["n_nodes"] == 2 * k
    assert star["max_degree"] == 2 * k - 1 > f["max_degree"]
    assert star["lambda1_bin"] < 0.5 * f["lambda1_bin"]


def test_block_addresses_are_reproducible_distinct_and_avoid_the_background():
    from specad.injection import BLOCK_TARGET_NET, BLOCK_TARGET_SIZE, BlockConfig, block_addresses

    cfg = BlockConfig(n_sources=20, n_targets=30, seed=3)
    sources, targets = block_addresses(cfg, exclude=set())
    again = block_addresses(cfg, exclude=set())
    assert np.array_equal(sources, again[0]) and np.array_equal(targets, again[1])
    assert len(set(sources.tolist())) == 20 and len(set(targets.tolist())) == 30
    assert ((targets >= BLOCK_TARGET_NET) & (targets < BLOCK_TARGET_NET + BLOCK_TARGET_SIZE)).all()
    other = block_addresses(BlockConfig(n_sources=20, n_targets=30, seed=4), exclude=set())
    assert not np.array_equal(sources, other[0]) and not np.array_equal(targets, other[1])
    # адреса фону не стають ні джерелом, ні ціллю
    busy = set(sources.tolist()) | set(targets.tolist())
    clean_sources, clean_targets = block_addresses(cfg, exclude=busy)
    assert not busy & (set(clean_sources.tolist()) | set(clean_targets.tolist()))
    # коли вільних цілей менше, ніж потрібно, це помилка, а не тихе скорочення блоку
    full = {BLOCK_TARGET_NET + i for i in range(BLOCK_TARGET_SIZE - 5)}
    with pytest.raises(ValueError, match="вільних"):
        block_addresses(BlockConfig(n_sources=2, n_targets=6), exclude=full)
    with pytest.raises(ValueError, match="більше, ніж діапазон"):
        block_addresses(BlockConfig(n_sources=2, n_targets=BLOCK_TARGET_SIZE + 1), exclude=set())
