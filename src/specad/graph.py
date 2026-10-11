"""Побудова розрідженої симетричної матриці суміжності вікна з агрегатів ребер."""

from __future__ import annotations

import numpy as np
import pandas as pd
import scipy.sparse as sp

WEIGHTS = ("bin", "log", "raw")
"""Схеми ваг ребра: наявність зв'язку, log(1+пакети), кількість пакетів."""


def edge_weights(packets: np.ndarray, weight: str) -> np.ndarray:
    """Ваги ребер за вибраною схемою."""
    if weight == "bin":
        return np.ones(len(packets), dtype=np.float64)
    if weight == "log":
        return np.log1p(np.asarray(packets, dtype=np.float64))
    if weight == "raw":
        return np.asarray(packets, dtype=np.float64)
    raise ValueError(f"невідома схема ваг: {weight!r}, очікується одна з {WEIGHTS}")


def build_adjacency(
    edges: pd.DataFrame, weight: str = "bin"
) -> tuple[sp.csr_matrix, np.ndarray]:
    """Агрегати ребер вікна → (A, nodes), де nodes[i] — IP вершини з індексом i.

    edges: колонки ip_a, ip_b, packets. Матриця симетрична, петлі відкидаються.
    """
    if len(edges) == 0:
        return sp.csr_matrix((0, 0)), np.zeros(0, dtype=np.uint32)
    ip_a = edges["ip_a"].to_numpy()
    ip_b = edges["ip_b"].to_numpy()
    nodes, inv = np.unique(np.concatenate([ip_a, ip_b]), return_inverse=True)
    half = len(edges)
    w = edge_weights(edges["packets"].to_numpy(), weight)
    n = len(nodes)
    A = sp.coo_matrix((w, (inv[:half], inv[half:])), shape=(n, n))
    A = (A + A.T).tocsr()
    A.setdiag(0.0)
    A.eliminate_zeros()
    return A, nodes.astype(np.uint32)
