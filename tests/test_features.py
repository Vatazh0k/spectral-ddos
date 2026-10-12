"""Збірка вектора ознак вікна та локалізація жертви."""
import numpy as np
import pandas as pd

from specad import spectral
from specad.features import FEATURE_NAMES, window_features
from specad.ipaddr import ip_to_int

VICTIM = "192.168.10.50"


def star_edges(n_bots: int, packets: int = 1) -> pd.DataFrame:
    """Зірка: n_bots ботів з 198.18.x.x по одному ребру до жертви."""
    bots = [ip_to_int(f"198.18.{i // 256}.{i % 256}") for i in range(n_bots)]
    victim = ip_to_int(VICTIM)
    a = np.array([min(b, victim) for b in bots], dtype=np.uint32)
    b = np.array([max(b, victim) for b in bots], dtype=np.uint32)
    return pd.DataFrame(
        {"ip_a": a, "ip_b": b, "packets": np.full(n_bots, packets, dtype=np.int32)}
    )


def test_all_feature_names_present():
    f = window_features(star_edges(20))
    for name in FEATURE_NAMES:
        assert name in f
    assert f["n_nodes"] == 21 and f["n_edges"] == 20


def test_star_features_match_theory():
    n = 300
    f = window_features(star_edges(n))
    assert np.isclose(f["lambda1_bin"], np.sqrt(n), rtol=1e-5)
    assert np.isclose(f["gap_bin"], np.sqrt(n), rtol=1e-5)
    assert np.isclose(f["ipr_v1"], 0.25 + 1.0 / (4 * n), rtol=1e-4)
    assert np.isclose(f["lambda2_lsym"], 1.0, rtol=1e-5)


def test_victim_is_localized_by_principal_eigenvector():
    f = window_features(star_edges(50))
    assert f["victim_top1"] == ip_to_int(VICTIM)
    assert ip_to_int(VICTIM) in f["victim_top3"]
    assert len(f["victim_top3"]) == 3


def test_weighted_feature_reacts_to_packet_counts():
    light = window_features(star_edges(50, packets=1))
    heavy = window_features(star_edges(50, packets=1000))
    assert np.isclose(light["lambda1_bin"], heavy["lambda1_bin"], rtol=1e-6)
    assert heavy["lambda1_w"] > light["lambda1_w"]


def test_empty_window_gives_zero_features():
    f = window_features(star_edges(0))
    assert f["n_nodes"] == 0 and f["lambda1_bin"] == 0.0 and f["victim_top1"] == 0
    assert f["victim_top3"] == []


def test_window_with_only_self_loops_has_no_graph_and_no_victim():
    # пакет з адреси на саму себе не описує взаємодії; інакше ipr_v1 дорівнював би 1.0
    # на графі без жодного ребра, тобто давав би максимальний сигнал аномалії з нічого
    loops = pd.DataFrame(
        {
            "ip_a": np.array([ip_to_int("10.0.0.1"), ip_to_int("10.0.0.2")], dtype=np.uint32),
            "ip_b": np.array([ip_to_int("10.0.0.1"), ip_to_int("10.0.0.2")], dtype=np.uint32),
            "packets": np.array([5, 7], dtype=np.int32),
        }
    )
    f = window_features(loops)
    assert f["n_nodes"] == 0 and f["n_edges"] == 0
    assert f["ipr_v1"] == 0.0 and f["victim_top3"] == []


def test_n_edges_counts_graph_edges_not_rows():
    f = window_features(star_edges(4))
    assert f["n_edges"] == 4
    with_duplicate = pd.concat([star_edges(4), star_edges(4).head(1)], ignore_index=True)
    assert window_features(with_duplicate)["n_edges"] == 4


def test_victim_top3_order_is_stable():
    # n = 300, бо на n = 50 нестабільне сортування випадково дає той самий порядок
    # і тест не ловив би регрес; на 300 воно дає зворотний
    first = window_features(star_edges(300))["victim_top3"]
    second = window_features(star_edges(300))["victim_top3"]
    assert first == second
    assert first[0] == ip_to_int(VICTIM)
    assert first[1:] == sorted(first[1:])  # серед рівних за |v₁| ботів порядок за адресою


def test_lambda1_and_gap_come_from_the_same_decomposition():
    f = window_features(star_edges(300))
    # gap = λ₁ − λ₂, а λ₂ зірки дорівнює нулю, тож обидва числа мусять збігатися точно
    assert f["gap_bin"] == f["lambda1_bin"]


def test_window_features_decomposes_the_binary_adjacency_once(monkeypatch):
    # збіг чисел цього не доводить: на зірці обидва розклади дають однаково точний
    # результат, тож рахуємо самі виклики eigsh на матриці з одиничними вагами
    real = spectral.eigsh
    on_binary: list[bool] = []

    def counting(A, *args, **kwargs):
        on_binary.append(bool(np.all(A.data == 1.0)))
        return real(A, *args, **kwargs)

    monkeypatch.setattr(spectral, "eigsh", counting)
    window_features(star_edges(300, packets=5))  # 301 вершина > DENSE_LIMIT; ваги log ≠ 1
    assert sum(on_binary) == 1


def test_max_degree_is_reported_and_bounds_lambda1():
    # √Δ ≤ λ₁ ≤ Δ — саме тому максимальний степінь є природним конкурентом λ₁
    f = window_features(star_edges(120))
    assert f["max_degree"] == 120
    assert np.sqrt(f["max_degree"]) <= f["lambda1_bin"] + 1e-9
    assert f["lambda1_bin"] <= f["max_degree"] + 1e-9
    assert window_features(star_edges(0))["max_degree"] == 0
