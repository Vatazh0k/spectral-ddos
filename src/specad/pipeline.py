"""Етап 2: агрегати ребер (+ синтетична інжекція) → таблиця ознак вікон.

Виділено в окрему функцію, бо потрібне і CLI етапу 2, і експериментам E1/E3, які
перебирають конфігурації в пам'яті без проміжних файлів.
"""

from __future__ import annotations

from dataclasses import replace
from typing import Sequence

import numpy as np
import pandas as pd

from .features import window_features
from .injection import (
    BlockConfig,
    InjectionConfig,
    SurgeConfig,
    _attack_frame,
    block_addresses,
    block_frame,
    bot_ips,
    packets_per_bot,
    position_seed,
    surge_addresses,
    surge_frame,
)

FEATURE_DTYPES = {
    "window_id": "int32",
    "n_nodes": "int32",
    "n_edges": "int32",
    "victim_top1": "uint32",
    "label": "int8",
    "n_bots": "int32",
    "seed": "int32",
    "duration": "int32",
    "positions": "int32",
    "bytes_per_packet": "int32",
    "packets_per_bot": "int32",
}
"""Колонки, які pandas інакше вивів би як int64; решта — float64, рядки або списки."""


def median_window_packets(windows: pd.DataFrame) -> float:
    """Медіана пакетів на непорожнє вікно — масштаб для volume_ratio інжекції."""
    nonempty = windows.loc[windows["packets"] > 0, "packets"]
    return float(nonempty.median()) if len(nonempty) else 0.0


def inject_many(
    edges: pd.DataFrame,
    windows: pd.DataFrame,
    cfg: InjectionConfig,
    positions: Sequence[int],
    median_packets: float | None = None,
) -> tuple[pd.DataFrame, pd.DataFrame, np.ndarray]:
    """Інжекція в кілька початкових вікон.

    Повертає (ребра, підсумки вікон, мітки). Ребра атак збираються в список і доклеюються
    одним concat: окремий concat і сортування денної таблиці на кожну позицію були вузьким
    місцем перебору (заміри в задачі 16).

    Seed кожної позиції походить від (cfg.seed, номер позиції), тож ботнети різні й між
    позиціями, і між повторами, але все лишається відтворюваним.
    """
    attacks = [
        (replace(cfg, seed=position_seed(cfg.seed, i)), int(start))
        for i, start in enumerate(positions)
    ]
    return apply_attacks(edges, windows, attacks, median_packets)


def apply_attacks(
    edges: pd.DataFrame,
    windows: pd.DataFrame,
    attacks: Sequence[tuple[InjectionConfig, int]],
    median_packets: float | None = None,
) -> tuple[pd.DataFrame, pd.DataFrame, np.ndarray]:
    """Спільний крок інжекції: кожна атака — це (конфігурація з уже готовим seed, початкове вікно).

    І inject_many, і injection.inject йдуть через цю функцію, тож оновлення підсумків вікон
    (пакети, байти, NaN в ентропіях, n_nodes/n_edges) існує в одному місці.
    """
    if median_packets is None:
        median_packets = median_window_packets(windows)
    labels = np.zeros(len(windows), dtype=np.int8)
    id_to_row = {int(w): i for i, w in enumerate(windows["window_id"].tolist())}
    ts_by_window = windows.set_index("window_id")["win_start_ts"].to_dict()
    out_windows = windows.copy()

    exclude = set(edges["ip_a"].tolist()) | set(edges["ip_b"].tolist())
    frames = [edges]
    for cfg_i, start in attacks:
        bots = bot_ips(cfg_i.n_bots, cfg_i.seed, exclude)
        exclude |= set(int(ip) for ip in bots)
        per_bot = packets_per_bot(cfg_i, median_packets)
        for offset in range(cfg_i.duration):
            wid = start + offset
            if wid not in ts_by_window:
                raise ValueError(f"вікна {wid} немає в таблиці вікон")
            frames.append(_attack_frame(cfg_i, wid, ts_by_window[wid], per_bot, bots))
            _add_window_traffic(
                out_windows,
                id_to_row[wid],
                cfg_i.n_bots * per_bot,
                cfg_i.n_bots * per_bot * cfg_i.bytes_per_packet,
            )
            labels[id_to_row[wid]] = 1

    out_edges = _assemble_day(frames, windows, out_windows, np.flatnonzero(labels))
    return out_edges, out_windows, labels


def _add_window_traffic(out_windows: pd.DataFrame, row_index: int, packets: int, n_bytes: int) -> None:
    """Підсумки вікна після доданого трафіку: пакети, байти й NaN в ентропіях.

    Спільний крок для атак і доброякісних спалахів. Ентропії за адресами джерела й отримувача
    неможливо відтворити з агрегатів ребер, тож після будь-якої інжекції вони невідомі.
    """
    row = out_windows.index[row_index]  # не позиція, а мітка індексу
    out_windows.loc[row, "packets"] += packets
    out_windows.loc[row, "bytes"] += n_bytes
    out_windows.loc[row, "entropy_src"] = np.nan
    out_windows.loc[row, "entropy_dst"] = np.nan


def _assemble_day(
    frames: list[pd.DataFrame],
    windows: pd.DataFrame,
    out_windows: pd.DataFrame,
    touched_rows: np.ndarray,
) -> pd.DataFrame:
    """Склеює ребра дня й перераховує n_nodes та n_edges зачеплених вікон.

    Лічильники беруться з ребер, а не збільшуються на кількість доданих джерел: жертва могла
    й не бути вершиною цього вікна, і тоді приріст інший. Спільний крок для атак і спалахів.
    """
    out_edges = pd.concat(frames, ignore_index=True).sort_values(
        ["window_id", "ip_a", "ip_b"], ignore_index=True
    )
    for row_index in sorted({int(i) for i in touched_rows}):
        wid = int(windows["window_id"].iloc[row_index])
        part = out_edges[out_edges["window_id"] == wid]
        row = out_windows.index[row_index]
        out_windows.loc[row, "n_nodes"] = len(set(part["ip_a"]) | set(part["ip_b"]))
        out_windows.loc[row, "n_edges"] = len(part)
    return out_edges


def add_benign_surges(
    edges: pd.DataFrame,
    windows: pd.DataFrame,
    cfg: SurgeConfig,
    positions: Sequence[int],
    targets: np.ndarray | None = None,
) -> tuple[pd.DataFrame, pd.DataFrame, np.ndarray]:
    """Доброякісні спалахи у вказаних вікнах: ребра, оновлені підсумки й маска вікон.

    Мітки атак не ставляться: спалах — це нормальний трафік. Маска потрібна, щоб
    порахувати частку хибних тривог саме на цих вікнах — це і є вирішальне порівняння
    спектральних ознак із лічильниками обсягу.

    targets — наявні сервери фону, на які сідає спалах (див. surge_addresses). Клієнти
    різних вікон можуть збігатися: кожне вікно є окремим графом, а розподіл кожного
    спалаху залежить від його позиції через seed. Тому адреси клієнтів не накопичуються
    в exclude, і спалах із тисячами клієнтів у кількох вікнах не вичерпує діапазон.
    """
    ts_by_window = windows.set_index("window_id")["win_start_ts"].to_dict()
    id_to_row = {int(w): i for i, w in enumerate(windows["window_id"].tolist())}
    exclude = set(edges["ip_a"].tolist()) | set(edges["ip_b"].tolist())
    out_windows = windows.copy()
    surge_mask = np.zeros(len(windows), dtype=bool)
    frames = [edges]
    for i, start in enumerate(positions):
        cfg_i = replace(cfg, seed=position_seed(cfg.seed, i))
        wid = int(start)
        if wid not in ts_by_window:
            raise ValueError(f"вікна {wid} немає в таблиці вікон")
        clients, servers = surge_addresses(cfg_i, exclude, targets)
        frames.append(surge_frame(cfg_i, wid, ts_by_window[wid], clients, servers))
        added = cfg_i.n_clients * cfg_i.packets_per_client
        _add_window_traffic(out_windows, id_to_row[wid], added, added * cfg_i.bytes_per_packet)
        surge_mask[id_to_row[wid]] = True

    out_edges = _assemble_day(frames, windows, out_windows, np.flatnonzero(surge_mask))
    return out_edges, out_windows, surge_mask


def add_coordinated_blocks(
    edges: pd.DataFrame,
    windows: pd.DataFrame,
    cfg: BlockConfig,
    positions: Sequence[int],
) -> tuple[pd.DataFrame, pd.DataFrame, np.ndarray]:
    """Скоординовані блоки у вказаних вікнах: ребра, підсумки й мітки атак.

    На відміну від спалаху, це атака, тож мітка ставиться. На відміну від зірки, у блоку
    немає однієї жертви, тому поля локалізації для таких вікон лишаються невизначеними.

    Збирається тими самими помічниками, що й спалахи (_add_window_traffic, _assemble_day).
    Блок кожної позиції має власний seed від (cfg.seed, номер позиції), тож джерела й цілі
    різні між позиціями. Адреси різних вікон можуть збігатися: кожне вікно є окремим графом.
    """
    ts_by_window = windows.set_index("window_id")["win_start_ts"].to_dict()
    id_to_row = {int(w): i for i, w in enumerate(windows["window_id"].tolist())}
    exclude = set(edges["ip_a"].tolist()) | set(edges["ip_b"].tolist())
    labels = np.zeros(len(windows), dtype=np.int8)
    out_windows = windows.copy()
    frames = [edges]
    for i, start in enumerate(positions):
        cfg_i = replace(cfg, seed=position_seed(cfg.seed, i))
        wid = int(start)
        if wid not in ts_by_window:
            raise ValueError(f"вікна {wid} немає в таблиці вікон")
        sources, targets = block_addresses(cfg_i, exclude)
        frames.append(block_frame(cfg_i, wid, ts_by_window[wid], sources, targets))
        added = cfg_i.n_sources * cfg_i.n_targets * cfg_i.packets_per_edge
        _add_window_traffic(out_windows, id_to_row[wid], added, added * cfg_i.bytes_per_packet)
        labels[id_to_row[wid]] = 1

    out_edges = _assemble_day(frames, windows, out_windows, np.flatnonzero(labels))
    return out_edges, out_windows, labels


def compute_feature_table(
    edges: pd.DataFrame,
    windows: pd.DataFrame,
    weight: str = "log",
    labels: np.ndarray | None = None,
    meta: dict | None = None,
    only_windows: Sequence[int] | None = None,
) -> pd.DataFrame:
    """Один рядок на вікно: спектральні ознаки, контекст, розмітка, метадані прогону.

    n_nodes / n_edges беруться з ребер (саме їх бачить граф), а не з підсумків вікна.
    only_windows обмежує обчислення переліком вікон: інжекція змінює лише кілька вікон
    із тисяч, і перераховувати через це весь день немає потреби.
    """
    if labels is not None and len(labels) != len(windows):
        raise ValueError(
            f"довжина масиву міток ({len(labels)}) не дорівнює кількості вікон ({len(windows)})"
        )
    empty = edges.iloc[0:0]
    groups = {int(key): group for key, group in edges.groupby("window_id")}
    wanted = None if only_windows is None else {int(w) for w in only_windows}
    rows: list[dict] = []
    for i, w in enumerate(windows.itertuples(index=False)):
        wid = int(w.window_id)
        if wanted is not None and wid not in wanted:
            continue
        feats = window_features(groups.get(wid, empty), weight=weight)
        row = {
            "window_id": wid,
            "win_start_ts": float(w.win_start_ts),
            **feats,
            "packets": int(w.packets),
            "bytes": int(w.bytes),
            "entropy_src": float(w.entropy_src),
            "entropy_dst": float(w.entropy_dst),
            "label": int(labels[i]) if labels is not None else 0,
            "weight": weight,
        }
        if meta:
            row.update(meta)
        rows.append(row)
    table = pd.DataFrame(rows)
    narrow = {name: dtype for name, dtype in FEATURE_DTYPES.items() if name in table.columns}
    return table.astype(narrow)


def feature_table_with_injection(
    clean: pd.DataFrame,
    edges: pd.DataFrame,
    windows: pd.DataFrame,
    cfg: InjectionConfig,
    positions: Sequence[int],
    weight: str = "log",
    meta: dict | None = None,
) -> pd.DataFrame:
    """Таблиця ознак дня з інжекцією, перераховуючи лише зачеплені вікна.

    Чисті вікна беруться з готової таблиці clean, яку достатньо порахувати один раз на
    день. Результат мусить бути тим самим, що й при повному перерахунку (це перевіряє
    test_patched_feature_table_matches_a_full_recompute): оптимізація, яка змінює числа
    експерименту, була б гіршою за повільний перебір.
    """
    injected_edges, injected_windows, labels = inject_many(edges, windows, cfg, positions)
    affected = sorted(
        {int(start) + offset for start in positions for offset in range(cfg.duration)}
    )
    patch = compute_feature_table(
        injected_edges,
        injected_windows,
        weight=weight,
        labels=labels,
        meta=meta,
        only_windows=affected,
    )
    table = clean.copy()
    if meta:
        for key, value in meta.items():
            table[key] = value
    table["label"] = labels
    table = table.set_index("window_id")
    patch = patch.set_index("window_id")
    table.loc[patch.index, patch.columns] = patch
    table = table.reset_index()
    narrow = {name: dtype for name, dtype in FEATURE_DTYPES.items() if name in table.columns}
    return table.astype(narrow)
