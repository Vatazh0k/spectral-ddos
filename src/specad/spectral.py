"""Спектральні характеристики графа вікна.

Модуль не знає нічого про мережевий трафік: на вхід подається симетрична розріджена
матриця, на вихід — спектральні величини. Усі функції терплять вироджені входи
(нуль або одна вершина) і повертають для них нулі, бо порожні вікна трапляються.
"""

from __future__ import annotations

import numpy as np
import scipy.sparse as sp
from scipy.sparse.csgraph import connected_components
from scipy.sparse.linalg import eigsh

DENSE_LIMIT = 200
"""До цього розміру розкладаємо щільно: для малих графів це швидше й надійніше за eigsh."""

LSYM_DENSE_LIMIT = 3000
"""Межа щільного обчислення λ₂(L_sym) (за специфікацією, розділ 4.2)."""


def top_eigenvalues(A: sp.spmatrix, k: int = 2) -> np.ndarray:
    """k найбільших власних значень симетричної матриці, відсортовані за спаданням.

    Якщо вершин менше, ніж потрібно значень, решта заповнюється нулями.
    """
    n = A.shape[0]
    out = np.zeros(k, dtype=np.float64)
    if n == 0:
        return out
    if n <= DENSE_LIMIT or k >= n - 1:
        vals = np.linalg.eigvalsh(A.toarray().astype(np.float64))[::-1]
    else:
        vals = eigsh(A.astype(np.float64), k=k, which="LA", return_eigenvectors=False)
        vals = np.sort(vals)[::-1]
    m = min(k, vals.size)
    out[:m] = vals[:m]
    return out


def principal_eigenpair(A: sp.spmatrix) -> tuple[float, np.ndarray]:
    """(λ₁, v₁): найбільше власне значення та його власний вектор з ‖v₁‖₂ = 1."""
    n = A.shape[0]
    if n == 0:
        return 0.0, np.zeros(0, dtype=np.float64)
    if n <= DENSE_LIMIT:
        vals, vecs = np.linalg.eigh(A.toarray().astype(np.float64))
        return float(vals[-1]), np.asarray(vecs[:, -1], dtype=np.float64)
    vals, vecs = eigsh(A.astype(np.float64), k=1, which="LA")
    return float(vals[0]), np.asarray(vecs[:, 0], dtype=np.float64)


def ipr(v: np.ndarray) -> float:
    """Inverse participation ratio Σv⁴/(Σv²)²: 1/n для делокалізованого, ≈0.25 для зірки."""
    if v.size == 0:
        return 0.0
    s2 = float(np.sum(np.square(v)))
    if s2 == 0.0:
        return 0.0
    return float(np.sum(np.power(v, 4)) / s2**2)


def largest_component(A: sp.csr_matrix) -> tuple[sp.csr_matrix, np.ndarray]:
    """Підматриця найбільшої компоненти зв'язності та індекси її вершин у вихідній нумерації."""
    n = A.shape[0]
    if n == 0:
        return A.tocsr(), np.zeros(0, dtype=np.int64)
    n_comp, labels = connected_components(A, directed=False)
    if n_comp == 1:
        return A.tocsr(), np.arange(n, dtype=np.int64)
    keep = np.flatnonzero(labels == int(np.argmax(np.bincount(labels))))
    sub = A.tocsr()[keep][:, keep]
    return sub, keep.astype(np.int64)


def lambda2_normalized_laplacian(A: sp.csr_matrix) -> float:
    """λ₂(L_sym) на найбільшій компоненті зв'язності; 0, якщо в ній менше двох вершин.

    L_sym = I − D^(-1/2) A D^(-1/2), спектр лежить у [0, 2]. Для великих компонент
    найменші власні значення беремо як 2 − λ_max(2I − L): матриця 2I − L невід'ємно
    визначена, тому eigsh(which="LA") на ній стійкий.
    """
    B, _ = largest_component(A)
    n = B.shape[0]
    if n < 2:
        return 0.0
    deg = np.asarray(B.sum(axis=1), dtype=np.float64).ravel()
    inv_sqrt = np.where(deg > 0, 1.0 / np.sqrt(np.where(deg > 0, deg, 1.0)), 0.0)
    D = sp.diags(inv_sqrt)
    L = (sp.eye(n) - D @ B @ D).tocsr()
    if n <= LSYM_DENSE_LIMIT:
        vals = np.linalg.eigvalsh(L.toarray())
    else:
        top = eigsh((2.0 * sp.eye(n) - L).tocsr(), k=2, which="LA", return_eigenvectors=False)
        vals = np.sort(2.0 - top)
    return float(np.sort(vals)[1])
