"""Збірка вектора ознак вікна та локалізація жертви."""
import numpy as np
import pandas as pd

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
