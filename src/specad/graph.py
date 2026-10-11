"""Побудова розрідженої симетричної матриці суміжності вікна з агрегатів ребер."""

from __future__ import annotations

import numpy as np
import pandas as pd
import scipy.sparse as sp

WEIGHTS = ("bin", "log", "raw")
"""Схеми ваг ребра: наявність зв'язку, log(1+пакети), кількість пакетів."""


def check_weight(weight: str) -> None:
    """Перевірка схеми ваг окремо від обчислення: порожнє вікно теж має її проходити."""
    if weight not in WEIGHTS:
        raise ValueError(f"невідома схема ваг: {weight!r}, очікується одна з {WEIGHTS}")


def edge_weights(packets: np.ndarray, weight: str) -> np.ndarray:
    """Ваги ребер за вибраною схемою."""
    check_weight(weight)
    if weight == "bin":
        return np.ones(len(packets), dtype=np.float64)
    if weight == "log":
        return np.log1p(np.asarray(packets, dtype=np.float64))
    return np.asarray(packets, dtype=np.float64)


def build_adjacency(
    edges: pd.DataFrame, weight: str = "bin"
) -> tuple[sp.csr_matrix, np.ndarray]:
    """Агрегати ребер вікна → (A, nodes), де nodes[i] — IP вершини з індексом i.

    edges: колонки ip_a, ip_b, packets. Матриця симетрична, без петель і без явно
    збережених нулів (останнього вимагає спектральний шар: `connected_components`
    вважає збережений нуль ребром). Рядки з ip_a == ip_b відкидаються разом із
    вершинами, у яких інших ребер немає: граф описує взаємодію між різними адресами,
    а вершина без ребер дала б хибний сигнал локалізації жертви.
    """
    check_weight(weight)
    pairs = edges[edges["ip_a"] != edges["ip_b"]]
    if len(pairs) == 0:
        return sp.csr_matrix((0, 0)), np.zeros(0, dtype=np.uint32)
    ip_a = pairs["ip_a"].to_numpy()
    ip_b = pairs["ip_b"].to_numpy()
    nodes, inv = np.unique(np.concatenate([ip_a, ip_b]), return_inverse=True)
    half = len(pairs)
    w = edge_weights(pairs["packets"].to_numpy(), weight)
    n = len(nodes)
    A = sp.coo_matrix((w, (inv[:half], inv[half:])), shape=(n, n))
    A = (A + A.T).tocsr()
    if weight == "bin":
        A.data[:] = 1.0  # дублікати чи дзеркальні рядки не повинні давати вагу 2
    A.setdiag(0.0)
    A.eliminate_zeros()
    return A, nodes.astype(np.uint32)
