"""Спектральні ознаки перевіряються на графах із відомим спектром."""
import numpy as np
import scipy.sparse as sp

from specad import spectral


def star(n_leaves: int) -> sp.csr_matrix:
    """K(1, n): вершина 0 — центр, вершини 1..n — листя."""
    rows = np.zeros(n_leaves, dtype=np.int64)
    cols = np.arange(1, n_leaves + 1, dtype=np.int64)
    data = np.ones(n_leaves)
    A = sp.coo_matrix((data, (rows, cols)), shape=(n_leaves + 1, n_leaves + 1))
    return (A + A.T).tocsr()


def complete(n: int) -> sp.csr_matrix:
    A = sp.csr_matrix(np.ones((n, n)) - np.eye(n))
    return A


def path(n: int) -> sp.csr_matrix:
    rows = np.arange(n - 1, dtype=np.int64)
    A = sp.coo_matrix((np.ones(n - 1), (rows, rows + 1)), shape=(n, n))
    return (A + A.T).tocsr()


def test_star_lambda1_is_sqrt_n():
    for n in (3, 10, 400):
        lam1, _ = spectral.principal_eigenpair(star(n))
        assert np.isclose(lam1, np.sqrt(n), rtol=1e-6)


def test_star_gap_equals_lambda1_because_lambda2_is_zero():
    vals = spectral.top_eigenvalues(star(10), k=2)
    assert np.isclose(vals[0], np.sqrt(10), rtol=1e-6)
    assert np.isclose(vals[1], 0.0, atol=1e-8)


def test_star_ipr_approaches_quarter():
    for n in (10, 100, 1000):
        _, v1 = spectral.principal_eigenpair(star(n))
        assert np.isclose(spectral.ipr(v1), 0.25 + 1.0 / (4 * n), rtol=1e-5)


def test_star_lambda2_of_normalized_laplacian_is_one():
    assert np.isclose(spectral.lambda2_normalized_laplacian(star(25)), 1.0, rtol=1e-6)


def test_complete_graph_spectrum():
    n = 12
    vals = spectral.top_eigenvalues(complete(n), k=2)
    assert np.isclose(vals[0], n - 1, rtol=1e-6)
    assert np.isclose(vals[1], -1.0, rtol=1e-6)
    assert np.isclose(spectral.lambda2_normalized_laplacian(complete(n)), n / (n - 1), rtol=1e-6)


def test_path_of_four_vertices():
    lam1, v1 = spectral.principal_eigenpair(path(4))
    assert np.isclose(lam1, (1 + np.sqrt(5)) / 2, rtol=1e-6)
    # спектр L_sym шляху P_n: 1 − cos(kπ/(n−1)), тож для P4 λ₂ = 1 − cos(π/3) = 0.5
    assert np.isclose(spectral.lambda2_normalized_laplacian(path(4)), 0.5, rtol=1e-6)


def test_largest_component_picks_the_star_not_the_triangle():
    A = sp.block_diag([star(10), complete(3)]).tocsr()
    B, idx = spectral.largest_component(A)
    assert B.shape[0] == 11
    assert idx.tolist() == list(range(11))
    assert np.isclose(spectral.lambda2_normalized_laplacian(A), 1.0, rtol=1e-6)


def test_lambda2_sparse_branch_agrees_with_theory():
    # 3501 вершина > LSYM_DENSE_LIMIT, тож працює гілка через eigsh на 2I − L
    assert np.isclose(spectral.lambda2_normalized_laplacian(star(3500)), 1.0, rtol=1e-5)


def test_degenerate_graphs_give_zeros_instead_of_raising():
    empty = sp.csr_matrix((0, 0))
    single = sp.csr_matrix((1, 1))
    assert spectral.top_eigenvalues(empty, k=2).tolist() == [0.0, 0.0]
    assert spectral.principal_eigenpair(empty)[0] == 0.0
    assert spectral.lambda2_normalized_laplacian(single) == 0.0
    assert spectral.ipr(np.zeros(0)) == 0.0
