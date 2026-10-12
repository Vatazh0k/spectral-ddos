"""Побудова матриці суміжності з агрегатів ребер вікна."""
import numpy as np
import pandas as pd
import pytest

from specad.graph import build_adjacency, edge_weights
from specad.ipaddr import int_to_ip, ip_to_int


def edges(rows):
    """rows: список (ip_a, ip_b, packets). Кінці подаються рядками для читабельності."""
    return pd.DataFrame(
        {
            "ip_a": np.array([ip_to_int(a) for a, _, _ in rows], dtype=np.uint32),
            "ip_b": np.array([ip_to_int(b) for _, b, _ in rows], dtype=np.uint32),
            "packets": np.array([p for _, _, p in rows], dtype=np.int32),
        }
    )


def test_ip_roundtrip():
    assert ip_to_int("192.168.10.50") == 3232238130
    assert int_to_ip(3232238130) == "192.168.10.50"


def test_adjacency_is_symmetric_and_nodes_are_sorted():
    A, nodes = build_adjacency(edges([("10.0.0.2", "10.0.0.1", 5), ("10.0.0.1", "10.0.0.3", 7)]))
    assert nodes.tolist() == [ip_to_int("10.0.0.1"), ip_to_int("10.0.0.2"), ip_to_int("10.0.0.3")]
    dense = A.toarray()
    assert np.allclose(dense, dense.T)
    assert dense[0, 1] == 1.0 and dense[0, 2] == 1.0 and dense[1, 2] == 0.0


def test_weight_schemes():
    packets = np.array([1, 9, 99], dtype=np.int32)
    assert edge_weights(packets, "bin").tolist() == [1.0, 1.0, 1.0]
    assert np.allclose(edge_weights(packets, "log"), np.log1p([1.0, 9.0, 99.0]))
    assert edge_weights(packets, "raw").tolist() == [1.0, 9.0, 99.0]
    with pytest.raises(ValueError):
        edge_weights(packets, "sqrt")


def test_weighted_adjacency_uses_packets():
    A, nodes = build_adjacency(edges([("10.0.0.1", "10.0.0.2", 9)]), weight="log")
    assert np.isclose(A.toarray()[0, 1], np.log1p(9.0))


def test_self_loops_are_dropped():
    A, nodes = build_adjacency(edges([("10.0.0.1", "10.0.0.1", 4), ("10.0.0.1", "10.0.0.2", 1)]))
    assert A.diagonal().tolist() == [0.0, 0.0]
    assert A.nnz == 2


def test_empty_window_gives_empty_matrix():
    A, nodes = build_adjacency(edges([]))
    assert A.shape == (0, 0) and nodes.size == 0


def test_empty_window_still_validates_the_weight_scheme():
    # інакше хибна схема проходила б непомітно на порожніх вікнах
    with pytest.raises(ValueError):
        build_adjacency(edges([]), weight="sqrt")


def test_duplicate_rows_do_not_inflate_the_binary_weight():
    A, _ = build_adjacency(edges([("10.0.0.1", "10.0.0.2", 3), ("10.0.0.1", "10.0.0.2", 5)]))
    assert A.toarray()[0, 1] == 1.0


def test_weights_land_on_the_right_pairs():
    rows = [("10.0.0.9", "10.0.0.1", 7), ("10.0.0.3", "10.0.0.9", 11), ("10.0.0.1", "10.0.0.3", 13)]
    A, nodes = build_adjacency(edges(rows), weight="raw")
    index = {int(ip): i for i, ip in enumerate(nodes)}
    dense = A.toarray()
    for a, b, packets in rows:
        i, j = index[ip_to_int(a)], index[ip_to_int(b)]
        assert dense[i, j] == packets and dense[j, i] == packets


def test_node_packet_entropy_grows_with_the_number_of_sources():
    from specad.graph import node_packet_entropy

    assert node_packet_entropy(edges([])) == 0.0
    # два вузли по 10 пакетів на спільному ребрі: розподіл рівномірний, ентропія 1 біт
    assert np.isclose(node_packet_entropy(edges([("10.0.0.1", "10.0.0.2", 10)])), 1.0)
    # зірка з трьох листків: центр має 3/6 пакетів, кожен листок 1/6
    star = [("10.0.0.1", "10.0.0.2", 1), ("10.0.0.1", "10.0.0.3", 1), ("10.0.0.1", "10.0.0.4", 1)]
    expected = -(0.5 * np.log2(0.5) + 3 * (1 / 6) * np.log2(1 / 6))
    assert np.isclose(node_packet_entropy(edges(star)), expected)
    # більше джерел — вища ентропія
    wide = [(f"10.0.{i // 256}.{i % 256}", "192.168.10.50", 1) for i in range(50)]
    assert node_packet_entropy(edges(wide)) > node_packet_entropy(edges(star))


def test_node_packet_entropy_ignores_self_loops():
    from specad.graph import node_packet_entropy

    rows = [("10.0.0.1", "10.0.0.1", 99), ("10.0.0.2", "10.0.0.3", 10)]
    assert np.isclose(node_packet_entropy(edges(rows)), 1.0)
