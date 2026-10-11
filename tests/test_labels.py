"""Розмітка вікон за інтервалами атак і допоміжна перевірка зсуву часу."""
from datetime import datetime, timedelta, timezone

import numpy as np
import pandas as pd
import pytest

from specad.ipaddr import ip_to_int
from specad.labels import (
    CICIDS2017,
    AttackInterval,
    label_windows,
    victim_packet_rate,
    victims_of,
)

DT = 30.0
VICTIM = "192.168.10.50"


def ts_of(local: str, offset_hours: float) -> float:
    """Unix-час локального рядка 'YYYY-MM-DD HH:MM' при заданому зсуві."""
    return datetime.fromisoformat(local).replace(
        tzinfo=timezone(timedelta(hours=offset_hours))
    ).timestamp()


def windows_around(local_start: str, offset_hours: float, n: int = 10) -> pd.DataFrame:
    base = ts_of(local_start, offset_hours)
    return pd.DataFrame(
        {
            "window_id": np.arange(n, dtype=np.int32),
            "win_start_ts": base + DT * np.arange(n),
        }
    )


def test_windows_inside_the_interval_are_labelled():
    intervals = (AttackInterval("test", "2017-07-05 10:00", "2017-07-05 10:02", VICTIM),)
    windows = windows_around("2017-07-05 09:59", -3.0)  # 10 вікон по 30 с
    labels = label_windows(windows, intervals, dt=DT, tz_offset_hours=-3.0)
    # вікна 2..5 починаються з 10:00:00, 10:00:30, 10:01:00, 10:01:30
    assert labels.tolist() == [0, 0, 1, 1, 1, 1, 0, 0, 0, 0]
    assert labels.dtype == np.int8


def test_window_touching_the_interval_start_is_not_labelled():
    intervals = (AttackInterval("test", "2017-07-05 10:00", "2017-07-05 10:01", VICTIM),)
    windows = pd.DataFrame(
        {
            "window_id": np.array([0, 1], dtype=np.int32),
            "win_start_ts": [ts_of("2017-07-05 09:59:30", -3.0), ts_of("2017-07-05 10:00", -3.0)],
        }
    )
    labels = label_windows(windows, intervals, dt=DT, tz_offset_hours=-3.0)
    assert labels.tolist() == [0, 1]


def test_wrong_timezone_offset_shifts_the_labels_away():
    intervals = (AttackInterval("test", "2017-07-05 10:00", "2017-07-05 10:02", VICTIM),)
    windows = windows_around("2017-07-05 09:59", -3.0)
    assert label_windows(windows, intervals, dt=DT, tz_offset_hours=0.0).sum() == 0


def test_known_dataset_days_are_declared():
    assert set(CICIDS2017) == {"wednesday", "friday"}
    assert all(iv.victim == VICTIM for day in CICIDS2017.values() for iv in day)
    assert victims_of(CICIDS2017["friday"]) == (ip_to_int(VICTIM),)


def test_overlap_is_pinned_on_a_misaligned_grid_with_several_intervals():
    # реальні дані саме такі: кілька інтервалів, хвилинна точність і довільний початок сітки
    intervals = (
        AttackInterval("short", "2017-07-05 10:00:05", "2017-07-05 10:00:15", VICTIM),
        AttackInterval("second", "2017-07-05 10:01:40", "2017-07-05 10:02:20", VICTIM),
    )
    windows = pd.DataFrame(
        {
            "window_id": np.arange(6, dtype=np.int32),
            "win_start_ts": ts_of("2017-07-05 09:59:50", -3.0) + DT * np.arange(6),
        }
    )
    # вікна починаються о 09:59:50, 10:00:20, 10:00:50, 10:01:20, 10:01:50, 10:02:20
    labels = label_windows(windows, intervals, dt=DT, tz_offset_hours=-3.0)
    assert labels.tolist() == [1, 0, 0, 1, 1, 0]


def test_offset_sign_follows_the_iso_convention():
    # жорстка константа, а не дзеркало реалізації: 10:00 за UTC−3 — це 13:00 UTC
    intervals = (AttackInterval("t", "2017-07-05 10:00", "2017-07-05 10:01", VICTIM),)
    windows = pd.DataFrame(
        {"window_id": np.array([0], dtype=np.int32), "win_start_ts": [1499259600.0]}
    )
    assert label_windows(windows, intervals, dt=DT, tz_offset_hours=-3.0).tolist() == [1]
    assert label_windows(windows, intervals, dt=DT, tz_offset_hours=3.0).tolist() == [0]


def test_victim_packet_rate_counts_the_victim_on_either_side_of_the_edge():
    v = ip_to_int(VICTIM)
    lower = ip_to_int("10.0.0.9")  # тут жертва — ip_b
    higher = ip_to_int("205.174.165.73")  # а тут ip_a
    edges = pd.DataFrame(
        {
            "window_id": np.array([0, 0, 1], dtype=np.int32),
            "ip_a": np.array([min(v, lower), min(v, higher), 1], dtype=np.uint32),
            "ip_b": np.array([max(v, lower), max(v, higher), 2], dtype=np.uint32),
            "packets": np.array([10, 4, 99], dtype=np.int32),
        }
    )
    rate = victim_packet_rate(edges, VICTIM)
    assert rate.loc[0] == 14  # обидва боки ребра пораховані
    assert 1 not in rate.index  # вікно без жертви відсутнє, а не нульове


def test_victim_packet_rate_sums_packets_touching_the_victim():
    v = ip_to_int(VICTIM)
    other = ip_to_int("10.0.0.9")
    edges = pd.DataFrame(
        {
            "window_id": np.array([0, 0, 1], dtype=np.int32),
            "ip_a": np.array([min(v, other), 1, min(v, other)], dtype=np.uint32),
            "ip_b": np.array([max(v, other), 2, max(v, other)], dtype=np.uint32),
            "packets": np.array([10, 7, 3], dtype=np.int32),
        }
    )
    rate = victim_packet_rate(edges, VICTIM)
    assert rate.loc[0] == 10 and rate.loc[1] == 3


def test_estimate_tz_offset_recovers_a_known_shift():
    from specad.labels import estimate_tz_offset

    true_offset = -3.0
    intervals = (AttackInterval("test", "2017-07-05 10:00", "2017-07-05 10:05", VICTIM),)
    n = 40
    base = ts_of("2017-07-05 09:50", true_offset)
    windows = pd.DataFrame(
        {
            "window_id": np.arange(n, dtype=np.int32),
            "win_start_ts": base + DT * np.arange(n),
            "packets": np.full(n, 100, dtype=np.int64),
        }
    )
    attacked = (windows["win_start_ts"] >= ts_of("2017-07-05 10:00", true_offset)) & (
        windows["win_start_ts"] < ts_of("2017-07-05 10:05", true_offset)
    )
    v = ip_to_int(VICTIM)
    other = ip_to_int("10.0.0.9")
    edges = pd.DataFrame(
        {
            "window_id": windows["window_id"].to_numpy(),
            "ip_a": np.full(n, min(v, other), dtype=np.uint32),
            "ip_b": np.full(n, max(v, other), dtype=np.uint32),
            "packets": np.where(attacked, 10000, 10).astype(np.int32),
        }
    )
    best, scan = estimate_tz_offset(edges, windows, intervals, dt=DT)
    assert np.isclose(best, true_offset)
    assert set(scan.columns) == {"tz_offset_hours", "ratio", "labelled_windows"}
    assert scan["ratio"].max() > 10.0


def test_estimate_tz_offset_refuses_when_the_victim_is_absent():
    # саме цей випадок перевірка й має ловити: IP жертви в константах не той, що в
    # завантаженому датасеті. Без неї функція повертала б −12 годин, і це виглядало б
    # як правдоподібна відповідь
    from specad.labels import estimate_tz_offset

    intervals = (AttackInterval("test", "2017-07-05 10:00", "2017-07-05 10:05", VICTIM),)
    windows = pd.DataFrame(
        {
            "window_id": np.arange(4, dtype=np.int32),
            "win_start_ts": ts_of("2017-07-05 09:50", -3.0) + DT * np.arange(4),
            "packets": np.full(4, 10, dtype=np.int64),
        }
    )
    other = ip_to_int("10.0.0.1")
    edges = pd.DataFrame(
        {
            "window_id": np.zeros(1, dtype=np.int32),
            "ip_a": np.array([other], dtype=np.uint32),
            "ip_b": np.array([other + 1], dtype=np.uint32),
            "packets": np.array([5], dtype=np.int32),
        }
    )
    with pytest.raises(ValueError, match="жертви"):
        estimate_tz_offset(edges, windows, intervals, dt=DT)


def test_excluded_intervals_are_declared_and_do_not_overlap_the_dos_ones():
    from specad.labels import EXCLUDED_CICIDS2017

    assert set(EXCLUDED_CICIDS2017) == {"wednesday", "friday"}
    for day, intervals in EXCLUDED_CICIDS2017.items():
        # сітка прив'язується до дати самого дня: середа і п'ятниця — різні доби
        midnight = f"{intervals[0].start[:10]} 00:00"
        windows = pd.DataFrame(
            {
                "window_id": np.arange(2880, dtype=np.int32),
                "win_start_ts": ts_of(midnight, -3.0) + DT * np.arange(2880),
            }
        )
        dos = label_windows(windows, CICIDS2017[day], dt=DT, tz_offset_hours=-3.0)
        other = label_windows(windows, intervals, dt=DT, tz_offset_hours=-3.0)
        assert other.sum() > 0, day
        # вікно не може бути одночасно DoS-атакою і виключеним: інакше ми б самі себе
        # позбавили частини позитивних прикладів
        assert not np.any((dos == 1) & (other == 1)), day


def test_estimate_tz_offset_rejects_a_candidate_with_almost_no_coverage():
    from specad.labels import estimate_tz_offset

    # інтервал на 20 хвилин при вікні 30 с мусить покривати близько 40 вікон; кандидат,
    # у якого розмічене одне вікно з піком, не може перемогти лише через високе відношення
    true_offset = -3.0
    intervals = (AttackInterval("test", "2017-07-05 10:00", "2017-07-05 10:20", VICTIM),)
    n = 200
    base = ts_of("2017-07-05 09:30", true_offset)
    windows = pd.DataFrame(
        {
            "window_id": np.arange(n, dtype=np.int32),
            "win_start_ts": base + DT * np.arange(n),
            "packets": np.full(n, 10, dtype=np.int64),
        }
    )
    attacked = (windows["win_start_ts"] >= ts_of("2017-07-05 10:00", true_offset)) & (
        windows["win_start_ts"] < ts_of("2017-07-05 10:20", true_offset)
    )
    v, other = ip_to_int(VICTIM), ip_to_int("10.0.0.9")
    edges = pd.DataFrame(
        {
            "window_id": windows["window_id"].to_numpy(),
            "ip_a": np.full(n, min(v, other), dtype=np.uint32),
            "ip_b": np.full(n, max(v, other), dtype=np.uint32),
            "packets": np.where(attacked, 5000, 10).astype(np.int32),
        }
    )
    best, scan = estimate_tz_offset(edges, windows, intervals, dt=DT)
    assert np.isclose(best, true_offset)
    # кандидати з майже нульовим покриттям узагалі не розглядаються
    assert (scan.loc[scan["ratio"] > 0, "labelled_windows"] >= 20).all()


def test_estimate_tz_offset_is_not_won_by_a_single_spike_window():
    from specad.labels import estimate_tz_offset

    # атака займає останні 40 вікон ряду, а найбільше трафіку (пік) припадає на останнє.
    # Кандидат із зсувом −3.325 год розмічає лише це одне вікно: його відношення
    # (≈66) вище за відношення справжнього зсуву (≈17), тож без перевірки покриття
    # він би переміг, хоча розмітка майже порожня
    true_offset = -3.0
    intervals = (AttackInterval("test", "2017-07-05 10:00", "2017-07-05 10:20", VICTIM),)
    n = 100
    base = ts_of("2017-07-05 09:30", true_offset)
    windows = pd.DataFrame(
        {
            "window_id": np.arange(n, dtype=np.int32),
            "win_start_ts": base + DT * np.arange(n),
            "packets": np.full(n, 10, dtype=np.int64),
        }
    )
    rate = np.full(n, 10, dtype=np.int32)
    rate[60:] = 100
    rate[-1] = 3000
    v, other = ip_to_int(VICTIM), ip_to_int("10.0.0.9")
    edges = pd.DataFrame(
        {
            "window_id": windows["window_id"].to_numpy(),
            "ip_a": np.full(n, min(v, other), dtype=np.uint32),
            "ip_b": np.full(n, max(v, other), dtype=np.uint32),
            "packets": rate,
        }
    )
    candidates = np.array([true_offset, -3.325])
    best, scan = estimate_tz_offset(edges, windows, intervals, dt=DT, candidates=candidates)
    assert scan["labelled_windows"].tolist() == [40, 1]
    assert np.isclose(best, true_offset)
    assert scan.loc[scan["labelled_windows"] == 1, "ratio"].item() == 0.0
