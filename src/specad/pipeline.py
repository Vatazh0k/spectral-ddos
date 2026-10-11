"""Етап 2: агрегати ребер (+ синтетична інжекція) → таблиця ознак вікон.

Виділено в окрему функцію, бо потрібне і CLI етапу 2, і експериментам E1/E3, які
перебирають конфігурації в пам'яті без проміжних файлів.
"""

from __future__ import annotations

from dataclasses import replace
from typing import Iterable, Sequence

import numpy as np
import pandas as pd

from .features import window_features
from .injection import InjectionConfig, inject

FEATURE_DTYPES = {
    "window_id": "int32",
    "n_nodes": "int32",
    "n_edges": "int32",
    "victim_top1": "uint32",
    "label": "int8",
    "n_bots": "int32",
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
) -> tuple[pd.DataFrame, pd.DataFrame, np.ndarray]:
    """Інжекція в кілька початкових вікон.

    Повертає (ребра, підсумки вікон, мітки). Підсумки повертаються разом із ребрами, бо
    базові методи за обсягом трафіку читають саме їх.

    Кожна позиція отримує свій seed (cfg.seed + номер позиції), тому ботнети в різних
    атаках різні, але все лишається відтворюваним.
    """
    median_packets = median_window_packets(windows)
    out_edges, out_windows = edges, windows
    labels = np.zeros(len(windows), dtype=np.int8)
    id_to_row = {int(w): i for i, w in enumerate(windows["window_id"].tolist())}
    for i, start in enumerate(positions):
        out_edges, out_windows = inject(
            out_edges, out_windows, replace(cfg, seed=cfg.seed + i), int(start), median_packets
        )
        for offset in range(cfg.duration):
            row = id_to_row.get(int(start) + offset)
            if row is not None:
                labels[row] = 1
    return out_edges, out_windows, labels


def compute_feature_table(
    edges: pd.DataFrame,
    windows: pd.DataFrame,
    weight: str = "log",
    labels: np.ndarray | None = None,
    meta: dict | None = None,
) -> pd.DataFrame:
    """Один рядок на вікно: спектральні ознаки, контекст, розмітка, метадані прогону.

    n_nodes / n_edges беруться з ребер (саме їх бачить граф), а не з підсумків вікна.
    """
    empty = edges.iloc[0:0]
    groups = {int(key): group for key, group in edges.groupby("window_id")}
    rows: list[dict] = []
    for i, w in enumerate(windows.itertuples(index=False)):
        wid = int(w.window_id)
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
