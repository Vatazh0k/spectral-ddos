"""Інтервали атак CIC-IDS2017 і розмітка вікон.

Час в описі датасету локальний для місця захоплення, а у PCAP — unix-час, тому зсув
задається явно параметром tz_offset_hours. Його не вгадують, а вимірюють: це робить
scripts/check_timezone.py, а процедура прогону описана в задачі 13.

Угода про знак: tz_offset_hours — зсув локального часу відносно UTC, як в ISO 8601,
тобто local = UTC + offset. Для CIC-IDS2017 (Канада) він від'ємний.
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

EXCLUDED_CICIDS2017: dict[str, tuple[AttackInterval, ...]] = {
    "wednesday": (
        AttackInterval("Heartbleed", "2017-07-05 15:12", "2017-07-05 15:32", "192.168.10.51"),
    ),
    "friday": (
        AttackInterval("Botnet ARES", "2017-07-07 10:02", "2017-07-07 11:02", "192.168.10.15"),
        AttackInterval("PortScan", "2017-07-07 13:55", "2017-07-07 15:29", "192.168.10.50"),
    ),
}
"""Атаки в тих самих захопленнях, які не належать до класу DDoS/DoS.

Такі вікна не можна рахувати ні атакою (вони поза межами роботи), ні нормою: у них справді
є атакуючий трафік, і він роздував би частку хибних тривог. Тому в оцінюванні вони
відкидаються. Інтервали, як і в CICIDS2017, підлягають звірці з документацією датасету.
"""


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

    Вікно [w, w+dt) вважається атакованим, якщо воно перетинається з [start, end):
    обидва кінці півінтервальні, тож вікно, яке лише торкається межі, не розмічається.
    tz_offset_hours — зсув за угодою ISO (local = UTC + offset). Результат позиційний:
    він відповідає порядку рядків переданої таблиці, а не значенням window_id.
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
    задекларований інтервал атаки. Ряд індексований window_id і містить лише ті вікна,
    де жертва взагалі з'являлася: відсутній індекс — це не нуль. Споживач має зробити
    reindex за таблицею вікон із fill_value=0, щоб дістати повну часову вісь.
    """
    v = ip_to_int(victim_ip)
    mask = (edges["ip_a"] == v) | (edges["ip_b"] == v)
    return edges.loc[mask].groupby("window_id")["packets"].sum()


def estimate_tz_offset(
    edges: pd.DataFrame,
    windows: pd.DataFrame,
    intervals: tuple[AttackInterval, ...],
    dt: float,
    candidates: np.ndarray | None = None,
) -> tuple[float, pd.DataFrame]:
    """Зсув, за якого інтервали атак найкраще накладаються на пік трафіку до жертви.

    Для кожного зсуву-кандидата рахується відношення середньої інтенсивності трафіку до
    жертви у розмічених вікнах до середньої в усіх інших. Кандидати, у яких розмічено
    менше половини очікуваного за тривалістю інтервалів числа вікон, дістають відношення
    0 і не можуть перемогти. Повертає (найкращий зсув, таблиця сканування) — таблицю
    варто показати в роботі як обґрунтування вибору.
    """
    if candidates is None:
        candidates = np.arange(-12.0, 12.5, 0.5)
    victim_ip = intervals[0].victim
    rate = victim_packet_rate(edges, victim_ip)
    series = (
        windows[["window_id"]]
        .assign(rate=windows["window_id"].map(rate).fillna(0.0).to_numpy(dtype=np.float64))["rate"]
        .to_numpy()
    )
    # очікуване покриття: сумарна тривалість інтервалів, поділена на довжину вікна.
    # Кандидат, у якого розмічене одне-два вікна з піком, дасть високе відношення на
    # майже порожній розмітці, тому такі кандидати не розглядаємо
    span = sum(_to_unix(iv.end, 0.0) - _to_unix(iv.start, 0.0) for iv in intervals)
    min_labelled = max(1, int(0.5 * span / dt))
    rows: list[dict] = []
    for offset in candidates:
        labels = label_windows(windows, intervals, dt, float(offset)).astype(bool)
        inside = series[labels]
        outside = series[~labels]
        ratio = (
            float(inside.mean() / outside.mean())
            if inside.size >= min_labelled and outside.size and outside.mean() > 0
            else 0.0
        )
        rows.append(
            {
                "tz_offset_hours": float(offset),
                "ratio": ratio,
                "labelled_windows": int(labels.sum()),
            }
        )
    scan = pd.DataFrame(rows)
    if scan["ratio"].max() <= 0.0:
        # без цієї перевірки функція повернула б −12 годин (перший кандидат) і виглядала б
        # як правдоподібна відповідь, хоча насправді міряти нічого
        raise ValueError(
            f"ні за якого зсуву немає трафіку до жертви {victim_ip} у розмічених вікнах, "
            "тож зсув виміряти неможливо: або IP жертви в CICIDS2017 не відповідає "
            "завантаженому датасету, або захоплення не покриває інтервал атаки"
        )
    best = float(scan.loc[scan["ratio"].idxmax(), "tz_offset_hours"])
    return best, scan
