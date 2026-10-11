"""Інтервали атак CIC-IDS2017 і розмітка вікон.

Час в описі датасету локальний для місця захоплення, а у PCAP — unix-час, тому зсув
задається явно параметром tz_offset_hours. Його не вгадують: вимірюють за графіком
victim_packet_rate (див. notebooks/01-data-check.ipynb і задачу 11).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

import numpy as np
import pandas as pd

from .ipaddr import ip_to_int


@dataclass(frozen=True)
class AttackInterval:
    """Інтервал атаки в локальному часі датасету."""

    name: str
    start: str
    end: str
    victim: str


CICIDS2017: dict[str, tuple[AttackInterval, ...]] = {
    "wednesday": (
        AttackInterval("Slowloris", "2017-07-05 09:47", "2017-07-05 10:10", "192.168.10.50"),
        AttackInterval("Slowhttptest", "2017-07-05 10:14", "2017-07-05 10:35", "192.168.10.50"),
        AttackInterval("Hulk", "2017-07-05 10:43", "2017-07-05 11:00", "192.168.10.50"),
        AttackInterval("GoldenEye", "2017-07-05 11:10", "2017-07-05 11:23", "192.168.10.50"),
    ),
    "friday": (
        AttackInterval("DDoS LOIC", "2017-07-07 15:56", "2017-07-07 16:16", "192.168.10.50"),
    ),
}
"""Початкові значення з опису датасету — підлягають звірці з документацією та перевірці."""


def _to_unix(local: str, tz_offset_hours: float) -> float:
    return (
        datetime.fromisoformat(local)
        .replace(tzinfo=timezone(timedelta(hours=tz_offset_hours)))
        .timestamp()
    )


def label_windows(
    windows: pd.DataFrame,
    intervals: tuple[AttackInterval, ...],
    dt: float,
    tz_offset_hours: float,
) -> np.ndarray:
    """1 для вікон, що перетинаються з будь-яким інтервалом атаки, інакше 0.

    Вікно [w, w+dt) вважається атакованим, якщо воно перетинається з [start, end).
    """
    labels = np.zeros(len(windows), dtype=np.int8)
    w_start = windows["win_start_ts"].to_numpy(dtype=np.float64)
    for iv in intervals:
        s = _to_unix(iv.start, tz_offset_hours)
        e = _to_unix(iv.end, tz_offset_hours)
        labels[(w_start < e) & (w_start + dt > s)] = 1
    return labels


def victims_of(intervals: tuple[AttackInterval, ...]) -> tuple[int, ...]:
    """Унікальні IP жертв (uint32) у порядку першої появи."""
    out: list[int] = []
    for iv in intervals:
        ip = ip_to_int(iv.victim)
        if ip not in out:
            out.append(ip)
    return tuple(out)


def victim_packet_rate(edges: pd.DataFrame, victim_ip: str) -> pd.Series:
    """Пакети за вікно на ребрах, один із кінців яких — жертва.

    Потрібно для перевірки зсуву часу: пік цього ряду має накладатися на
    задекларований інтервал атаки.
    """
    v = ip_to_int(victim_ip)
    mask = (edges["ip_a"] == v) | (edges["ip_b"] == v)
    return edges.loc[mask].groupby("window_id")["packets"].sum()
