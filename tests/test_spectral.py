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
    """K(n): повний граф, спектр A = {n−1, −1 кратності n−1}."""
    return sp.csr_matrix(np.ones((n, n)) - np.eye(n))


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


def test_top_eigenvalues_sparse_branch():
    # 401 і 300 вершин > DENSE_LIMIT, тож працює гілка eigsh
    vals = spectral.top_eigenvalues(star(400), k=2)
    assert np.isclose(vals[0], 20.0, rtol=1e-6)
    assert np.isclose(vals[1], 0.0, atol=1e-6)
    vals_k = spectral.top_eigenvalues(complete(300), k=2)
    assert np.isclose(vals_k[0], 299.0, rtol=1e-6)
    assert np.isclose(vals_k[1], -1.0, rtol=1e-6)


def test_lambda2_falls_back_when_the_fast_branch_cannot_converge():
    # ланцюжок на 3500 вершин: λ₂ ≈ 4e-7, швидка гілка не збігається, працює резерв
    n = 3500
    got = spectral.lambda2_normalized_laplacian(path(n))
    assert np.isclose(got, 1 - np.cos(np.pi / (n - 1)), rtol=1e-3)


def test_single_vertex_gives_zeros():
    single = sp.csr_matrix((1, 1))
    lam1, v1 = spectral.principal_eigenpair(single)
    assert lam1 == 0.0
    assert spectral.ipr(v1) == 0.0
    assert spectral.top_eigenvalues(single, k=2).tolist() == [0.0, 0.0]


def test_lambda2_sparse_branch_agrees_with_theory():
    # 3501 вершина > LSYM_DENSE_LIMIT, тож працює гілка через eigsh на 2I − L
    assert np.isclose(spectral.lambda2_normalized_laplacian(star(3500)), 1.0, rtol=1e-5)


def test_degenerate_graphs_give_zeros_instead_of_raising():
    empty = sp.csr_matrix((0, 0))
    single = sp.csr_matrix((1, 1))
    assert spectral.top_eigenvalues(empty, k=2).tolist() == [0.0, 0.0]
    assert spectral.principal_eigenpair(empty)[0] == 0.0
    for graph in (empty, single):
        # один вузол без ребер не має віддавати власний вектор: ipr дав би 1.0
        vals, vecs = spectral.top_eigenpairs(graph, k=2)
        assert vals.tolist() == [0.0, 0.0] and vecs.shape == (graph.shape[0], 2) and not vecs.any()
    assert spectral.lambda2_normalized_laplacian(single) == 0.0
    assert spectral.ipr(np.zeros(0)) == 0.0


def test_top_eigenpairs_returns_values_and_vectors_consistently():
    # один розклад замість двох: λ₁ у gap і λ₁ окремо мусять бути тим самим числом
    A = star(300)
    vals, vecs = spectral.top_eigenpairs(A, k=2)
    assert vals.shape == (2,) and vecs.shape == (A.shape[0], 2)
    assert np.isclose(vals[0], np.sqrt(300), rtol=1e-6)
    assert np.isclose(vals[1], 0.0, atol=1e-6)
    assert np.isclose(np.linalg.norm(vecs[:, 0]), 1.0)
    # вектор справді власний: A v = λ v
    assert np.allclose(A @ vecs[:, 0], vals[0] * vecs[:, 0], atol=1e-6)
