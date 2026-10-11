"""Агрегація потоку пакетів у ребра вікон та підсумки вікон.

Потік обробляється строго потоково: у пам'яті живе лише одне вікно, тому денний PCAP
на 10+ ГБ проходить за один раз. Пакети вважаються впорядкованими за часом майже всюди;
пакет із часом раніше поточного вікна зараховується до поточного вікна і додатково
враховується в late_packets, щоб такі випадки не зникали тихо.
"""

from __future__ import annotations

from typing import Iterable, Iterator

import numpy as np
import pandas as pd

WINDOW_DTYPES = {
    "window_id": "int32",
    "win_start_ts": "float64",
    "packets": "int64",
    "bytes": "int64",
    "n_nodes": "int32",
    "n_edges": "int32",
    "entropy_src": "float64",
    "entropy_dst": "float64",
    "late_packets": "int32",
    "self_loop_packets": "int32",
}
"""Типи колонок підсумків вікна за контрактом даних (dict зберігає й порядок колонок)."""

WINDOW_COLUMNS = tuple(WINDOW_DTYPES)

MAX_GAP_WINDOWS = 10_000
"""Скільки порожніх вікон поспіль допускається.

Один пакет із хибним часом (а в реальних захопленнях вони бувають) інакше створює
десятки мільйонів порожніх вікон і згортає решту файлу в одне вікно як «запізнілу»:
збій видно лише за лічильником late_packets. Межа перетворює це на явну помилку.
"""


def shannon_entropy(counts: Iterable[int]) -> float:
    """Ентропія Шеннона (у бітах) розподілу, заданого лічильниками."""
    c = np.fromiter((x for x in counts if x > 0), dtype=np.float64)
    if c.size == 0:
        return 0.0
    p = c / c.sum()
    # додавання нуля прибирає -0.0, яке виходить для розподілу з одного значення
    return float(-(p * np.log2(p)).sum()) + 0.0


def _edges_frame(window_id: int, start_ts: float, edges: dict) -> pd.DataFrame:
    """Словник ребер вікна → таблиця за контрактом даних."""
    keys = list(edges.keys())
    return pd.DataFrame(
        {
            "window_id": np.full(len(keys), window_id, dtype=np.int32),
            "win_start_ts": np.full(len(keys), start_ts, dtype=np.float64),
            "ip_a": np.array([k[0] for k in keys], dtype=np.uint32),
            "ip_b": np.array([k[1] for k in keys], dtype=np.uint32),
            "packets": np.array([edges[k][0] for k in keys], dtype=np.int32),
            "bytes": np.array([edges[k][1] for k in keys], dtype=np.int64),
        }
    )


def _summary(
    window_id: int,
    start_ts: float,
    edges: dict,
    src_counts: dict,
    dst_counts: dict,
    packets: int,
    total_bytes: int,
    late: int,
    self_loops: int,
) -> dict:
    """Підсумок одного вікна за його лічильниками."""
    # n_nodes і n_edges рахуються з ребер, щоб описувати той самий граф, що й ознаки:
    # адреса, яка лише надсилала пакети сама собі, вершиною графа не стає
    nodes = {ip for pair in edges for ip in pair}
    return {
        "window_id": int(window_id),
        "win_start_ts": float(start_ts),
        "packets": int(packets),
        "bytes": int(total_bytes),
        "n_nodes": len(nodes),
        "n_edges": len(edges),
        "entropy_src": shannon_entropy(src_counts.values()),
        "entropy_dst": shannon_entropy(dst_counts.values()),
        "late_packets": int(late),
        "self_loop_packets": int(self_loops),
    }


def iter_window_aggregates(
    records: Iterable[tuple[float, int, int, int]],
    ts0: float,
    dt: float,
    max_gap_windows: int = MAX_GAP_WINDOWS,
) -> Iterator[tuple[pd.DataFrame, dict]]:
    """Потоково віддає (ребра вікна, підсумок вікна) для кожного вікна, включно з порожніми.

    ts0 має бути не пізніше за час першого запису, інакше перші вікна дістануть
    від'ємні номери. Скрипт етапу 1 бере ts0 саме з першого пакета файлу.
    Розрив більший за max_gap_windows порожніх вікон вважається хибним часом у файлі
    і підіймає ValueError, а не мовчки породжує мільйони вікон.
    """
    if dt <= 0:
        raise ValueError(f"довжина вікна має бути додатною, отримано dt={dt!r}")
    cur: int | None = None
    edges: dict[tuple[int, int], list[int]] = {}
    src_counts: dict[int, int] = {}
    dst_counts: dict[int, int] = {}
    packets = 0
    total_bytes = 0
    late = 0
    self_loops = 0

    for ts, src, dst, length in records:
        length = int(length)  # numpy-скаляр тут призвів би до переповнення лічильника байтів
        wid = int((ts - ts0) // dt)
        if cur is None:
            cur = wid
        elif wid - cur > max_gap_windows:
            raise ValueError(
                f"пакет із часом {ts!r} потрапляє у вікно {wid}, а поточне — {cur}: "
                f"це {wid - cur} порожніх вікон поспіль при межі {max_gap_windows}. "
                "Найімовірніше, у файлі є пакет із хибним часом"
            )
        elif wid > cur:
            yield (
                _edges_frame(cur, ts0 + cur * dt, edges),
                _summary(cur, ts0 + cur * dt, edges, src_counts, dst_counts, packets, total_bytes, late, self_loops),
            )
            for empty_id in range(cur + 1, wid):
                yield (
                    _edges_frame(empty_id, ts0 + empty_id * dt, {}),
                    _summary(empty_id, ts0 + empty_id * dt, {}, {}, {}, 0, 0, 0, 0),
                )
            edges, src_counts, dst_counts = {}, {}, {}
            packets, total_bytes, late, self_loops = 0, 0, 0, 0
            cur = wid
        elif wid < cur:
            late += 1

        if src == dst:
            # пакет на самого себе не описує взаємодії: ребра не дає, але в обсяг вікна входить
            self_loops += 1
        else:
            key = (src, dst) if src < dst else (dst, src)
            slot = edges.get(key)
            if slot is None:
                edges[key] = [1, length]
            else:
                slot[0] += 1
                slot[1] += length
        src_counts[src] = src_counts.get(src, 0) + 1
        dst_counts[dst] = dst_counts.get(dst, 0) + 1
        packets += 1
        total_bytes += length

    if cur is not None:
        yield (
            _edges_frame(cur, ts0 + cur * dt, edges),
            _summary(cur, ts0 + cur * dt, edges, src_counts, dst_counts, packets, total_bytes, late, self_loops),
        )


def aggregate(
    records: Iterable[tuple[float, int, int, int]],
    ts0: float,
    dt: float,
    max_gap_windows: int = MAX_GAP_WINDOWS,
) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Зручна обгортка для тестів і малих файлів: усі вікна в двох таблицях."""
    edge_frames: list[pd.DataFrame] = []
    summaries: list[dict] = []
    for edges_df, summary in iter_window_aggregates(records, ts0, dt, max_gap_windows):
        if len(edges_df):
            edge_frames.append(edges_df)
        summaries.append(summary)
    edges = (
        pd.concat(edge_frames, ignore_index=True)
        if edge_frames
        else _edges_frame(0, ts0, {})
    )
    windows = pd.DataFrame(summaries, columns=list(WINDOW_COLUMNS)).astype(WINDOW_DTYPES)
    return edges, windows
