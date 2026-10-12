"""Спектральні характеристики графа вікна.

Модуль не знає нічого про мережевий трафік: на вхід подається симетрична розріджена
матриця, на вихід — спектральні величини. Усі функції терплять вироджені входи
(нуль або одна вершина) і повертають для них нулі, бо порожні вікна трапляються.
"""

from __future__ import annotations

import numpy as np
import scipy.sparse as sp
from scipy.sparse.csgraph import connected_components
from scipy.sparse.linalg import ArpackNoConvergence, eigsh

DENSE_LIMIT = 200
"""До цього розміру розкладаємо щільно: для малих графів це швидше й надійніше за eigsh."""

LSYM_DENSE_LIMIT = 3000
"""Межа щільного обчислення λ₂(L_sym) (за специфікацією, розділ 4.2)."""

LSYM_FAST_MAXITER = 200
"""Межа ітерацій швидкої гілки λ₂: за нею провал коштує 0.4 с замість 66 с (див. docs/notes)."""

SEED = 0
"""Seed стартового вектора ARPACK: без нього результати відрізняються між запусками."""


def _start_vector(n: int) -> np.ndarray:
    """Детермінований стартовий вектор для eigsh.

    Випадковий, а не з одиниць: вектор з одиниць сам є власним для регулярних графів,
    і Крилівський підпростір виродився б.
    """
    return np.random.default_rng(SEED).standard_normal(n)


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
        vals = eigsh(A.astype(np.float64), k=k, which="LA", return_eigenvectors=False, v0=_start_vector(n))
        vals = np.sort(vals)[::-1]
    m = min(k, vals.size)
    out[:m] = vals[:m]
    return out


def top_eigenpairs(A: sp.spmatrix, k: int = 2) -> tuple[np.ndarray, np.ndarray]:
    """k найбільших власних значень і відповідні вектори, значення за спаданням.

    Один розклад замість двох: інакше λ₁ окремо і λ₁ усередині спектрального проміжку
    приходять із різних викликів і можуть відрізнятися на похибку методу, а матриця
    розкладається двічі. Для нуля чи однієї вершини повертає нулі
    (як і principal_eigenpair): вектор єдиної вершини без ребер не можна віддавати
    як власний, бо ipr дав би на порожньому вікні 1.0.
    """
    n = A.shape[0]
    if n <= 1:
        return np.zeros(k), np.zeros((n, k))
    if n <= DENSE_LIMIT or k >= n - 1:
        vals, vecs = np.linalg.eigh(A.toarray().astype(np.float64))
        vals, vecs = vals[::-1], vecs[:, ::-1]
    else:
        vals, vecs = eigsh(A.astype(np.float64), k=k, which="LA", v0=_start_vector(n))
        order = np.argsort(vals)[::-1]
        vals, vecs = vals[order], vecs[:, order]
    out_vals = np.zeros(k)
    out_vecs = np.zeros((n, k))
    m = min(k, vals.size)
    out_vals[:m] = vals[:m]
    out_vecs[:, :m] = vecs[:, :m]
    return out_vals, out_vecs


def principal_eigenpair(A: sp.spmatrix) -> tuple[float, np.ndarray]:
    """(λ₁, v₁): найбільше власне значення та його власний вектор з ‖v₁‖₂ = 1."""
    n = A.shape[0]
    if n <= 1:
        # одна вершина без ребер: повертаємо нулі, щоб ipr не дав 1.0 на порожньому вікні
        return 0.0, np.zeros(n, dtype=np.float64)
    if n <= DENSE_LIMIT:
        vals, vecs = np.linalg.eigh(A.toarray().astype(np.float64))
        return float(vals[-1]), np.asarray(vecs[:, -1], dtype=np.float64)
    vals, vecs = eigsh(A.astype(np.float64), k=1, which="LA", v0=_start_vector(n))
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
    є два способи дістати найменші власні значення, і жоден не працює сам:

    * швидка гілка 2 − λ_max(2I − L): на графах трафіку це 0.2 с, але якщо λ₂ близький
      до нуля (ледь зв'язний граф), два найбільші власні значення 2I − L майже рівні,
      і Ланцош не збігається;
    * shift-invert коло нуля: на ледь зв'язних графах точний і миттєвий, але на щільніших
      розклад дає заповнення і коштує сотні секунд.

    Тому: швидка гілка з межею ітерацій, а на її провалі — shift-invert. Заміри, що
    обґрунтовують цей вибір, у docs/notes/2026-10-11-lambda2-method.md.
    """
    B, _ = largest_component(A)
    n = B.shape[0]
    if n < 2:
        return 0.0
    # B — компонента зв'язності з принаймні двома вершинами, тож усі степені додатні
    deg = np.asarray(B.sum(axis=1), dtype=np.float64).ravel()
    D = sp.diags(1.0 / np.sqrt(deg))
    L = (sp.eye(n) - D @ B @ D).tocsr()
    if n <= LSYM_DENSE_LIMIT:
        return float(np.sort(np.linalg.eigvalsh(L.toarray()))[1])
    try:
        top = eigsh(
            (2.0 * sp.eye(n) - L).tocsr(),
            k=2,
            which="LA",
            return_eigenvectors=False,
            v0=_start_vector(n),
            maxiter=LSYM_FAST_MAXITER,
        )
        return float(np.sort(2.0 - top)[1])
    except ArpackNoConvergence:
        vals = eigsh(
            L.tocsc(),
            k=2,
            sigma=-1e-6,
            which="LM",
            return_eigenvectors=False,
            v0=_start_vector(n),
        )
        return float(np.sort(vals)[1])
