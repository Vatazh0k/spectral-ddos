"""Розмітка вікон за інтервалами атак і допоміжна перевірка зсуву часу."""
from datetime import datetime, timedelta, timezone

import numpy as np
import pandas as pd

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
