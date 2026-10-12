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

    Контракт даних не допускає двох рядків на ту саму пару, але якщо вони трапляться,
    ваги `log` і `raw` складуться (log(1+p₁)+log(1+p₂), а не log(1+p₁+p₂)), а `bin`
    лишиться одиницею. Окремої перевірки тут немає: вона коштувала б групування на
    кожному вікні, а джерело рядків — етап 1, який видає по одному рядку на пару.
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


def node_packet_entropy(edges: pd.DataFrame) -> float:
    """Ентропія Шеннона (у бітах) розподілу пакетів по вузлах графа вікна.

    Напрямок у моделі графа згорнутий, тому це безнапрямкова версія ознаки з роботи
    Lakhina та ін.: не ентропія адрес джерела чи отримувача, а ентропія того, як трафік
    вікна розподілений між хостами. Принципово, що вона рахується з ребер: отже,
    синтетична інжекція її змінює, і базовий метод за ентропією справді конкурує зі
    спектральним (ентропії з підсумків вікна інжекція змінити не може).
    """
    if len(edges) == 0:
        return 0.0
    pairs = edges[edges["ip_a"] != edges["ip_b"]]
    if len(pairs) == 0:
        return 0.0
    ips = np.concatenate([pairs["ip_a"].to_numpy(), pairs["ip_b"].to_numpy()])
    packets = np.tile(pairs["packets"].to_numpy().astype(np.float64), 2)
    order = np.argsort(ips, kind="stable")
    ips, packets = ips[order], packets[order]
    starts = np.r_[0, np.flatnonzero(np.diff(ips)) + 1]
    per_node = np.add.reduceat(packets, starts)
    total = per_node.sum()
    if total <= 0:
        return 0.0
    p = per_node[per_node > 0] / total
    return float(-(p * np.log2(p)).sum()) + 0.0


def max_degree(A: sp.csr_matrix) -> int:
    """Максимальний степінь вершини графа вікна.

    Природний неспектральний конкурент λ₁: для простого графа √Δ ≤ λ₁ ≤ Δ, тож порівняння
    зі спектром без цієї величини було б неповним (базовий метод B3).
    """
    if A.shape[0] == 0:
        return 0
    return int(A.getnnz(axis=1).max())
