"""Агрегація пакетів у ребра вікон і підсумки вікон."""
import numpy as np
import pytest

from specad.ipaddr import ip_to_int
from specad.windowing import aggregate, iter_window_aggregates, shannon_entropy

A = ip_to_int("10.0.0.1")
B = ip_to_int("10.0.0.2")
C = ip_to_int("10.0.0.3")
TS0 = 1000.0
DT = 10.0


def test_shannon_entropy():
    assert shannon_entropy([]) == 0.0
    assert shannon_entropy([5]) == 0.0
    assert np.isclose(shannon_entropy([2, 2]), 1.0)
    assert np.isclose(shannon_entropy([2, 1, 1]), 1.5)
    assert np.isclose(shannon_entropy([3, 1]), 0.8112781, rtol=1e-6)


def test_both_directions_collapse_into_one_edge():
    edges, windows = aggregate(
        [(1000.0, A, B, 100), (1001.0, B, A, 200)], ts0=TS0, dt=DT
    )
    assert len(edges) == 1
    row = edges.iloc[0]
    assert (row["ip_a"], row["ip_b"]) == (A, B)
    assert row["packets"] == 2 and row["bytes"] == 300
    assert windows.iloc[0]["n_edges"] == 1 and windows.iloc[0]["n_nodes"] == 2


def test_entropies_use_direction_before_it_is_collapsed():
    records = [
        (1000.0, A, B, 10),
        (1001.0, A, B, 10),
        (1002.0, B, A, 10),
        (1003.0, A, C, 10),
    ]
    _, windows = aggregate(records, ts0=TS0, dt=DT)
    w = windows.iloc[0]
    assert np.isclose(w["entropy_src"], 0.8112781, rtol=1e-6)  # A:3, B:1
    assert np.isclose(w["entropy_dst"], 1.5, rtol=1e-6)  # B:2, A:1, C:1
    assert w["packets"] == 4 and w["bytes"] == 40


def test_window_boundary_is_left_closed():
    edges, windows = aggregate(
        [(1009.999, A, B, 1), (1010.0, A, C, 1)], ts0=TS0, dt=DT
    )
    assert edges["window_id"].tolist() == [0, 1]
    assert windows["window_id"].tolist() == [0, 1]
    assert windows["win_start_ts"].tolist() == [1000.0, 1010.0]


def test_windows_without_packets_are_still_emitted():
    edges, windows = aggregate(
        [(1000.0, A, B, 1), (1035.0, A, B, 1)], ts0=TS0, dt=DT
    )
    assert windows["window_id"].tolist() == [0, 1, 2, 3]
    assert windows["packets"].tolist() == [1, 0, 0, 1]
    assert windows["n_nodes"].tolist() == [2, 0, 0, 2]
    assert edges["window_id"].tolist() == [0, 3]


def test_late_packet_is_counted_in_current_window_and_tallied():
    edges, windows = aggregate(
        [(1015.0, A, B, 1), (1002.0, A, C, 1)], ts0=TS0, dt=DT
    )
    assert windows["window_id"].tolist() == [1]
    assert windows.iloc[0]["late_packets"] == 1
    assert windows.iloc[0]["packets"] == 2
    assert sorted(edges["ip_b"].tolist()) == sorted([B, C])
    # ребро запізнілого пакета має лежати саме в поточному вікні
    assert edges["window_id"].tolist() == [1, 1]
    assert windows.iloc[0]["n_edges"] == 2


def test_n_nodes_counts_only_vertices_of_the_graph():
    # адреса, яка лише надсилала пакети сама собі, вершиною графа не стає
    edges, windows = aggregate(
        [(1000.0, A, B, 10), (1001.0, C, C, 10)], ts0=TS0, dt=DT
    )
    assert len(edges) == 1
    w = windows.iloc[0]
    assert w["n_nodes"] == 2 and w["n_edges"] == 1
    assert w["self_loop_packets"] == 1


def test_entropies_include_self_loop_packets():
    # петля ребра не дає, але в розподілах адрес присутня; джерело петлі (C) інше, ніж
    # у звичайного пакета, інакше тест не ловив би її втрату саме в розподілі джерел
    _, windows = aggregate([(1000.0, C, C, 50), (1001.0, A, B, 10)], ts0=TS0, dt=DT)
    w = windows.iloc[0]
    assert np.isclose(w["entropy_src"], 1.0)  # джерела C і A по разу
    assert np.isclose(w["entropy_dst"], 1.0)  # отримувачі C і B по разу


def test_packet_length_is_coerced_to_python_int():
    # numpy-скаляр переповнив би лічильник: два np.int32(2**31 - 1) дають -2
    big = np.int32(2**31 - 1)
    _, windows = aggregate([(1000.0, A, B, big), (1001.0, A, B, big)], ts0=TS0, dt=DT)
    assert windows.iloc[0]["bytes"] == 2 * (2**31 - 1)


def test_absurd_time_gap_is_rejected_instead_of_making_millions_of_windows():
    records = [(1000.0, A, B, 1), (1000.0 + DT * 20_000, A, B, 1)]
    with pytest.raises(ValueError, match="порожніх вікон"):
        aggregate(records, ts0=TS0, dt=DT)
    # у межах дозволеного розриву все працює як раніше
    edges, windows = aggregate(
        [(1000.0, A, B, 1), (1000.0 + DT * 5, A, B, 1)], ts0=TS0, dt=DT, max_gap_windows=10
    )
    assert windows["window_id"].tolist() == [0, 1, 2, 3, 4, 5]


def test_non_positive_window_length_is_rejected():
    with pytest.raises(ValueError, match="додатною"):
        aggregate([(1000.0, A, B, 1)], ts0=TS0, dt=0.0)


def test_self_loop_packets_make_no_edge_but_count_in_the_window():
    edges, windows = aggregate(
        [(1000.0, A, A, 50), (1001.0, A, B, 10)], ts0=TS0, dt=DT
    )
    assert len(edges) == 1 and (edges.iloc[0]["ip_a"], edges.iloc[0]["ip_b"]) == (A, B)
    w = windows.iloc[0]
    assert w["self_loop_packets"] == 1
    assert w["packets"] == 2 and w["bytes"] == 60
    assert w["n_nodes"] == 2 and w["n_edges"] == 1


def test_window_table_dtypes_match_the_data_contract():
    _, windows = aggregate([(1000.0, A, B, 10)], ts0=TS0, dt=DT)
    for column in ("window_id", "n_nodes", "n_edges", "late_packets", "self_loop_packets"):
        assert str(windows[column].dtype) == "int32", column
    assert str(windows["packets"].dtype) == "int64"
    assert str(windows["win_start_ts"].dtype) == "float64"


def test_entropy_of_a_single_source_is_positive_zero():
    _, windows = aggregate([(1000.0, A, B, 10)], ts0=TS0, dt=DT)
    entropy = windows.iloc[0]["entropy_src"]
    assert entropy == 0.0 and not np.signbit(entropy)


def test_iterator_yields_one_pair_per_window():
    out = list(iter_window_aggregates([(1000.0, A, B, 1), (1012.0, A, C, 1)], TS0, DT))
    assert [summary["window_id"] for _, summary in out] == [0, 1]
    assert all(set(df.columns) >= {"window_id", "win_start_ts", "ip_a", "ip_b", "packets", "bytes"} for df, _ in out)
