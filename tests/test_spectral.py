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


def complete_bipartite(k: int, m: int) -> sp.csr_matrix:
    """K(k,m): перші k вершин — ліва частка, наступні m — права."""
    rows = np.repeat(np.arange(k), m)
    cols = k + np.tile(np.arange(m), k)
    A = sp.coo_matrix((np.ones(k * m), (rows, cols)), shape=(k + m, k + m))
    return (A + A.T).tocsr()


def max_degree_of(A: sp.csr_matrix) -> int:
    return int(A.getnnz(axis=1).max())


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


def test_theorem_t2_complete_bipartite_spectrum():
    # λ₁(K(k,m)) = √(km); зокрема λ₁(K(k,k)) = k
    for k, m in ((5, 5), (12, 12), (3, 27), (40, 10)):
        lam1, _ = spectral.principal_eigenpair(complete_bipartite(k, m))
        assert np.isclose(lam1, np.sqrt(k * m), rtol=1e-6), (k, m)


def test_theorem_t5_block_is_invisible_to_the_degree_counter_inside_the_window():
    # Т5: для блоку K(k,k), вершинно незалежного від фону, максимальний степінь не
    # змінюється при k <= Δ, а λ₁ зростає рівно до k при k > λ₁ фону. Отже в
    # напівінтервалі (λ₁, Δ] блок видно лише спектрально.
    background = star(17)  # Δ = 17, λ₁ = √17 ≈ 4.123
    lam_bg, _ = spectral.principal_eigenpair(background)
    deg_bg = max_degree_of(background)
    assert deg_bg == 17 and np.isclose(lam_bg, np.sqrt(17), rtol=1e-6)

    for k in (5, 12, 17):  # усе вікно (λ₁, Δ]
        union = sp.block_diag([background, complete_bipartite(k, k)]).tocsr()
        assert max_degree_of(union) == deg_bg, k  # лічильник степеня сліпий
        lam1, _ = spectral.principal_eigenpair(union)
        assert np.isclose(lam1, k, rtol=1e-6), k  # а спектр бачить рівно k


def test_theorem_t5_boundaries_of_the_window():
    background = star(17)
    lam_bg, _ = spectral.principal_eigenpair(background)
    # нижче вікна (k <= λ₁): не видно нічим
    low = sp.block_diag([background, complete_bipartite(4, 4)]).tocsr()
    assert max_degree_of(low) == 17
    assert np.isclose(spectral.principal_eigenpair(low)[0], lam_bg, rtol=1e-6)
    # вище вікна (k > Δ): видно й за степенем
    high = sp.block_diag([background, complete_bipartite(20, 20)]).tocsr()
    assert max_degree_of(high) == 20
    assert np.isclose(spectral.principal_eigenpair(high)[0], 20.0, rtol=1e-6)


def test_theorem_t6_star_gain_is_linear_in_degree_and_square_root_in_lambda1():
    # Т6: приріст степеня лінійний за N, приріст λ₁ не перевищує √N (нерівність Вейля),
    # тож відношення приростів розбігається і на зірці перемагає лічильник степеня
    background = star(17)
    lam_bg, _ = spectral.principal_eigenpair(background)
    deg_bg = max_degree_of(background)
    previous_ratio = 0.0
    for n_leaves in (100, 1000, 10_000):
        union = sp.block_diag([background, star(n_leaves)]).tocsr()
        degree_gain = max_degree_of(union) - deg_bg
        lambda_gain = spectral.principal_eigenpair(union)[0] - lam_bg
        assert lambda_gain <= np.sqrt(n_leaves) + 1e-6, n_leaves  # межа Вейля
        assert degree_gain >= 0.8 * n_leaves, n_leaves  # приріст степеня лінійний
        ratio = degree_gain / lambda_gain
        assert ratio > previous_ratio, n_leaves  # відношення зростає
        previous_ratio = ratio
