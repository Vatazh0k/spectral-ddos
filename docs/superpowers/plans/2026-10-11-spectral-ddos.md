# План реалізації: спектральне виявлення DDoS/DoS

> **Для агентів-виконавців:** ОБОВ'ЯЗКОВИЙ ПІД-SKILL: використовуйте superpowers:subagent-driven-development (рекомендовано) або superpowers:executing-plans для виконання плану задача за задачею. Кроки позначені чекбоксами (`- [ ]`).

**Мета:** побудувати конвеєр, який із PCAP робить віконні графи трафіку, обчислює спектральні ознаки, виявляє DDoS/DoS без учителя і дає метрики для порівняння зі неспектральними базовими методами.

**Архітектура:** три етапи з кешуванням у parquet: (1) PCAP → агрегати ребер і підсумки вікон; (2) агрегати (+ синтетична інжекція) → таблиця ознак вікон; (3) ознаки → детектори, метрики, рисунки. Бібліотека `src/specad/` містить чисті функції без побічних ефектів; скрипти в `scripts/` — тонкі CLI над нею.

**Стек:** Python 3.12+, numpy, scipy (sparse + eigsh), pandas, pyarrow, scikit-learn, matplotlib, dpkt, pytest.

**Специфікація:** `docs/superpowers/specs/2026-10-11-spectral-ddos-design.md`

## Глобальні обмеження

- Python ≥ 3.12. Якщо на 3.14 не стають wheels — `brew install python@3.12` і venv на ньому.
- Усі обчислення детерміновані: кожен випадковий вибір отримує явний `seed` (за замовчуванням 0).
- Цільовий FPR для вибору порога: **0.01**. Поріг завжди вибирається на валідаційній частині нормальних вікон, ніколи на тестовій.
- Розбиття нормального дня за часом: перші 60 % вікон — навчання, наступні 20 % — валідація (поріг), останні 20 % — тест.
- Δt за замовчуванням 30 с; абляції 10 і 60 с.
- Лише IPv4; не-IP пакети відкидаються; порти не враховуються.
- IP-адреси зберігаються як `uint32`; рядкове подання лише на межі з людиною (CLI, рисунки).
- Ребро неорієнтоване, кінці в канонічному порядку `ip_a < ip_b`.
- Мова коду й коментарів: англійські ідентифікатори, українські докстрінги й коментарі.
- Кожна задача закінчується комітом. Повідомлення коміту — українською, з рядком `Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>`.

## Контракти даних (єдині для всіх етапів)

`data/edges/<day>_w<dt>.parquet` — одне ребро на рядок:

| поле | тип |
|---|---|
| `window_id` | int32 |
| `win_start_ts` | float64 (unix) |
| `ip_a`, `ip_b` | uint32, `ip_a < ip_b` |
| `packets` | int32 |
| `bytes` | int64 |

`data/windows/<day>_w<dt>.parquet` — один рядок на вікно: `window_id` int32, `win_start_ts` float64, `packets` int64, `bytes` int64, `n_nodes` int32, `n_edges` int32, `entropy_src` float64, `entropy_dst` float64, `late_packets` int32, `self_loop_packets` int32. `n_nodes` і `n_edges` рахуються з ребер (без петель), тобто описують той самий граф, що бачать ознаки.

`results/features/<run_id>.parquet` — один рядок на вікно: `window_id` int32, `win_start_ts` float64, ознаки `lambda1_bin`, `lambda1_w`, `gap_bin`, `ipr_v1`, `lambda2_lsym` (float64), контекст `n_nodes` int32, `n_edges` int32, `packets` int64, `bytes` int64, `entropy_src`/`entropy_dst` float64, ентропія розподілу пакетів по вузлах `entropy_nodes` float64 (її рахують з ребер, тому вона єдина з ентропій реагує на інжекцію; `entropy_src` і `entropy_dst` для інжектованих вікон дорівнюють NaN), локалізація `victim_top1` uint32 і `victim_top3` list<int64> (pyarrow виводить саме int64 для списку зі звичайних int, і звужувати його немає потреби), розмітка `label` int8, метадані прогону `scenario` str, `n_bots` int32, `volume_ratio` float64, `weight` str. Звужені типи задає `FEATURE_DTYPES` у `pipeline.py`.

## Структура файлів

| Файл | Відповідальність |
|---|---|
| `src/specad/spectral.py` | чиста лінійна алгебра: λ₁, λ₂, проміжок, v₁, IPR, λ₂(L_sym), найбільша компонента |
| `src/specad/graph.py` | агрегати ребер → розріджена симетрична матриця суміжності + індекс вершин |
| `src/specad/features.py` | збірка вектора ознак одного вікна + локалізація жертви |
| `src/specad/ipaddr.py` | перетворення IPv4 ↔ uint32 |
| `src/specad/windowing.py` | потік пакетів → агрегати ребер і підсумки вікон (з ентропіями) |
| `src/specad/io_pcap.py` | потокове читання PCAP/PCAPNG |
| `src/specad/injection.py` | синтетичні сценарії S1–S4 на рівні агрегатів ребер |
| `src/specad/labels.py` | інтервали атак CIC-IDS2017, розмітка вікон, перевірка зсуву часу |
| `src/specad/detectors.py` | D1 (робастний z + EWMA), D2 (Isolation Forest), вибір порога |
| `src/specad/evaluate.py` | метрики вікон, затримка виявлення, точність локалізації |
| `src/specad/pipeline.py` | етап 2 як функція: агрегати + інжекція + розмітка → таблиця ознак |
| `scripts/extract_edges.py` | CLI етапу 1 |
| `scripts/compute_features.py` | CLI етапу 2 |
| `scripts/run_experiments.py` | CLI етапу 3: E1–E4, метрики, рисунки |

## Відхилення від специфікації (свідомі)

1. Додано модулі `features.py`, `pipeline.py`, `ipaddr.py`, яких не було в переліку специфікації: `spectral.py` залишається чистою лінійною алгеброю, а збірка ознак і етап 2 як функція потрібні і скриптам, і експериментам (DRY).
2. Ознака `lambda1_log` зі специфікації називається `lambda1_w`, а схема ваг пишеться в колонку `weight` — інакше в абляціях `bin`/`log`/`raw` назва суперечила б вмісту.
3. λ₂(L_sym) для великих компонент рахується як `2 − λ_max(2I − L)` через `eigsh(which="LA")` з обмеженням ітерацій, а shift-invert зі специфікації лишається резервом на випадок незбіжності. Заміри, що це обґрунтовують, — у `docs/notes/2026-10-11-lambda2-method.md`.
4. До підсумків вікна додано `late_packets` — кількість пакетів, що прийшли з часом раніше поточного вікна (PCAP не строго монотонний). Це потрібно, щоб такі пакети не зникали тихо.

---

### Задача 1: Каркас проєкту та спектральні ознаки

**Файли:**
- Створити: `pyproject.toml`
- Створити: `src/specad/__init__.py`
- Створити: `src/specad/spectral.py`
- Тест: `tests/test_spectral.py`

**Інтерфейси:**
- Споживає: нічого.
- Віддає: `top_eigenvalues(A, k=2) -> np.ndarray`, `principal_eigenpair(A) -> tuple[float, np.ndarray]`, `ipr(v) -> float`, `largest_component(A) -> tuple[csr_matrix, np.ndarray]`, `lambda2_normalized_laplacian(A) -> float`.

- [ ] **Крок 1: Створити `pyproject.toml`**

```toml
[build-system]
requires = ["setuptools>=69"]
build-backend = "setuptools.build_meta"

[project]
name = "specad"
version = "0.1.0"
description = "Виявлення DDoS/DoS-аномалій спектральними методами теорії графів"
requires-python = ">=3.12"
dependencies = [
    "numpy>=2.1",
    "scipy>=1.14",
    "pandas>=2.2",
    "pyarrow>=17",
    "scikit-learn>=1.5",
    "matplotlib>=3.9",
    "dpkt>=1.9.8",
]

[project.optional-dependencies]
dev = ["pytest>=8.3"]

[tool.setuptools.packages.find]
where = ["src"]

[tool.pytest.ini_options]
testpaths = ["tests"]
```

- [ ] **Крок 2: Створити venv і встановити залежності**

```bash
python3 -m venv .venv && .venv/bin/pip install -q -U pip && .venv/bin/pip install -q -e ".[dev]"
```

Очікується: встановлення без помилок. Якщо якийсь пакет не має wheel для цієї версії Python — `brew install python@3.12`, видалити `.venv`, повторити з `/opt/homebrew/bin/python3.12 -m venv .venv`.

- [ ] **Крок 3: Написати тест, що падає**

`tests/test_spectral.py`:

```python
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
    assert spectral.lambda2_normalized_laplacian(single) == 0.0
    assert spectral.ipr(np.zeros(0)) == 0.0
```

- [ ] **Крок 4: Запустити тест, переконатися, що падає**

```bash
.venv/bin/pytest tests/test_spectral.py -q
```

Очікується: `ModuleNotFoundError` або `AttributeError` — модуля `specad.spectral` ще немає.

- [ ] **Крок 5: Реалізувати `src/specad/spectral.py`**

Спершу `src/specad/__init__.py`:

```python
"""Виявлення DDoS/DoS-аномалій спектральними методами теорії графів."""

__all__ = ["spectral"]
```

Далі `src/specad/spectral.py`:

```python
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
```

- [ ] **Крок 6: Запустити тест, переконатися, що проходить**

```bash
.venv/bin/pytest tests/test_spectral.py -q
```

Очікується: `12 passed`.

- [ ] **Крок 7: Коміт**

```bash
git add pyproject.toml src/specad/__init__.py src/specad/spectral.py tests/test_spectral.py
git commit -m "Додано спектральні ознаки графа та каркас пакета" -m "Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>"
```

---

### Задача 2: Матриця суміжності вікна та збірка ознак

**Файли:**
- Створити: `src/specad/ipaddr.py`
- Створити: `src/specad/graph.py`
- Створити: `src/specad/features.py`
- Тест: `tests/test_graph.py`, `tests/test_features.py`

**Інтерфейси:**
- Споживає: `spectral.principal_eigenpair`, `spectral.top_eigenvalues`, `spectral.ipr`, `spectral.lambda2_normalized_laplacian` із задачі 1.
- Віддає: `ip_to_int(str) -> int`, `int_to_ip(int) -> str`, `build_adjacency(edges_df, weight="bin") -> tuple[csr_matrix, np.ndarray]`, `edge_weights(packets, weight) -> np.ndarray`, `window_features(edges_df, weight="log") -> dict`, константи `FEATURE_NAMES`, `WEIGHTS`.

- [ ] **Крок 1: Написати тести, що падають**

`tests/test_graph.py`:

```python
"""Побудова матриці суміжності з агрегатів ребер вікна."""
import numpy as np
import pandas as pd
import pytest

from specad.graph import build_adjacency, edge_weights
from specad.ipaddr import int_to_ip, ip_to_int


def edges(rows):
    """rows: список (ip_a, ip_b, packets). Кінці подаються рядками для читабельності."""
    return pd.DataFrame(
        {
            "ip_a": np.array([ip_to_int(a) for a, _, _ in rows], dtype=np.uint32),
            "ip_b": np.array([ip_to_int(b) for _, b, _ in rows], dtype=np.uint32),
            "packets": np.array([p for _, _, p in rows], dtype=np.int32),
        }
    )


def test_ip_roundtrip():
    assert ip_to_int("192.168.10.50") == 3232238130
    assert int_to_ip(3232238130) == "192.168.10.50"


def test_adjacency_is_symmetric_and_nodes_are_sorted():
    A, nodes = build_adjacency(edges([("10.0.0.2", "10.0.0.1", 5), ("10.0.0.1", "10.0.0.3", 7)]))
    assert nodes.tolist() == [ip_to_int("10.0.0.1"), ip_to_int("10.0.0.2"), ip_to_int("10.0.0.3")]
    dense = A.toarray()
    assert np.allclose(dense, dense.T)
    assert dense[0, 1] == 1.0 and dense[0, 2] == 1.0 and dense[1, 2] == 0.0


def test_weight_schemes():
    packets = np.array([1, 9, 99], dtype=np.int32)
    assert edge_weights(packets, "bin").tolist() == [1.0, 1.0, 1.0]
    assert np.allclose(edge_weights(packets, "log"), np.log1p([1.0, 9.0, 99.0]))
    assert edge_weights(packets, "raw").tolist() == [1.0, 9.0, 99.0]
    with pytest.raises(ValueError):
        edge_weights(packets, "sqrt")


def test_weighted_adjacency_uses_packets():
    A, nodes = build_adjacency(edges([("10.0.0.1", "10.0.0.2", 9)]), weight="log")
    assert np.isclose(A.toarray()[0, 1], np.log1p(9.0))


def test_self_loops_are_dropped():
    A, nodes = build_adjacency(edges([("10.0.0.1", "10.0.0.1", 4), ("10.0.0.1", "10.0.0.2", 1)]))
    assert A.diagonal().tolist() == [0.0, 0.0]
    assert A.nnz == 2


def test_empty_window_gives_empty_matrix():
    A, nodes = build_adjacency(edges([]))
    assert A.shape == (0, 0) and nodes.size == 0


def test_empty_window_still_validates_the_weight_scheme():
    # інакше хибна схема проходила б непомітно на порожніх вікнах
    with pytest.raises(ValueError):
        build_adjacency(edges([]), weight="sqrt")


def test_duplicate_rows_do_not_inflate_the_binary_weight():
    A, _ = build_adjacency(edges([("10.0.0.1", "10.0.0.2", 3), ("10.0.0.1", "10.0.0.2", 5)]))
    assert A.toarray()[0, 1] == 1.0


def test_weights_land_on_the_right_pairs():
    rows = [("10.0.0.9", "10.0.0.1", 7), ("10.0.0.3", "10.0.0.9", 11), ("10.0.0.1", "10.0.0.3", 13)]
    A, nodes = build_adjacency(edges(rows), weight="raw")
    index = {int(ip): i for i, ip in enumerate(nodes)}
    dense = A.toarray()
    for a, b, packets in rows:
        i, j = index[ip_to_int(a)], index[ip_to_int(b)]
        assert dense[i, j] == packets and dense[j, i] == packets
```

`tests/test_features.py`:

```python
"""Збірка вектора ознак вікна та локалізація жертви."""
import numpy as np
import pandas as pd

from specad.features import FEATURE_NAMES, window_features
from specad.ipaddr import ip_to_int

VICTIM = "192.168.10.50"


def star_edges(n_bots: int, packets: int = 1) -> pd.DataFrame:
    """Зірка: n_bots ботів з 198.18.x.x по одному ребру до жертви."""
    bots = [ip_to_int(f"198.18.{i // 256}.{i % 256}") for i in range(n_bots)]
    victim = ip_to_int(VICTIM)
    a = np.array([min(b, victim) for b in bots], dtype=np.uint32)
    b = np.array([max(b, victim) for b in bots], dtype=np.uint32)
    return pd.DataFrame(
        {"ip_a": a, "ip_b": b, "packets": np.full(n_bots, packets, dtype=np.int32)}
    )


def test_all_feature_names_present():
    f = window_features(star_edges(20))
    for name in FEATURE_NAMES:
        assert name in f
    assert f["n_nodes"] == 21 and f["n_edges"] == 20


def test_star_features_match_theory():
    n = 300
    f = window_features(star_edges(n))
    assert np.isclose(f["lambda1_bin"], np.sqrt(n), rtol=1e-5)
    assert np.isclose(f["gap_bin"], np.sqrt(n), rtol=1e-5)
    assert np.isclose(f["ipr_v1"], 0.25 + 1.0 / (4 * n), rtol=1e-4)
    assert np.isclose(f["lambda2_lsym"], 1.0, rtol=1e-5)


def test_victim_is_localized_by_principal_eigenvector():
    f = window_features(star_edges(50))
    assert f["victim_top1"] == ip_to_int(VICTIM)
    assert ip_to_int(VICTIM) in f["victim_top3"]
    assert len(f["victim_top3"]) == 3


def test_weighted_feature_reacts_to_packet_counts():
    light = window_features(star_edges(50, packets=1))
    heavy = window_features(star_edges(50, packets=1000))
    assert np.isclose(light["lambda1_bin"], heavy["lambda1_bin"], rtol=1e-6)
    assert heavy["lambda1_w"] > light["lambda1_w"]


def test_empty_window_gives_zero_features():
    f = window_features(star_edges(0))
    assert f["n_nodes"] == 0 and f["lambda1_bin"] == 0.0 and f["victim_top1"] == 0
    assert f["victim_top3"] == []


def test_window_with_only_self_loops_has_no_graph_and_no_victim():
    # пакет з адреси на саму себе не описує взаємодії; інакше ipr_v1 дорівнював би 1.0
    # на графі без жодного ребра, тобто давав би максимальний сигнал аномалії з нічого
    loops = pd.DataFrame(
        {
            "ip_a": np.array([ip_to_int("10.0.0.1"), ip_to_int("10.0.0.2")], dtype=np.uint32),
            "ip_b": np.array([ip_to_int("10.0.0.1"), ip_to_int("10.0.0.2")], dtype=np.uint32),
            "packets": np.array([5, 7], dtype=np.int32),
        }
    )
    f = window_features(loops)
    assert f["n_nodes"] == 0 and f["n_edges"] == 0
    assert f["ipr_v1"] == 0.0 and f["victim_top3"] == []


def test_n_edges_counts_graph_edges_not_rows():
    f = window_features(star_edges(4))
    assert f["n_edges"] == 4
    with_duplicate = pd.concat([star_edges(4), star_edges(4).head(1)], ignore_index=True)
    assert window_features(with_duplicate)["n_edges"] == 4


def test_victim_top3_order_is_stable():
    # n = 300, бо на n = 50 нестабільне сортування випадково дає той самий порядок
    # і тест не ловив би регрес; на 300 воно дає зворотний
    first = window_features(star_edges(300))["victim_top3"]
    second = window_features(star_edges(300))["victim_top3"]
    assert first == second
    assert first[0] == ip_to_int(VICTIM)
    assert first[1:] == sorted(first[1:])  # серед рівних за |v₁| ботів порядок за адресою
```

- [ ] **Крок 2: Запустити тести, переконатися, що падають**

```bash
.venv/bin/pytest tests/test_graph.py tests/test_features.py -q
```

Очікується: `ModuleNotFoundError: No module named 'specad.graph'`.

- [ ] **Крок 3: Реалізувати три модулі**

`src/specad/ipaddr.py`:

```python
"""Перетворення IPv4 між рядком і цілим числом. Усередині конвеєра IP — завжди uint32."""

from __future__ import annotations

import ipaddress


def ip_to_int(address: str) -> int:
    """'192.168.10.50' → 3232238130."""
    return int(ipaddress.IPv4Address(address))


def int_to_ip(value: int) -> str:
    """3232238130 → '192.168.10.50'."""
    return str(ipaddress.IPv4Address(int(value)))
```

`src/specad/graph.py`:

```python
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
```

`src/specad/features.py`:

```python
"""Збірка вектора спектральних ознак одного вікна та локалізація жертви."""

from __future__ import annotations

import numpy as np
import pandas as pd

from . import spectral
from .graph import build_adjacency

FEATURE_NAMES = ("lambda1_bin", "lambda1_w", "gap_bin", "ipr_v1", "lambda2_lsym")
"""Ознаки, які бачить спектральний детектор (решта полів — контекст і метадані)."""


def window_features(edges: pd.DataFrame, weight: str = "log") -> dict:
    """Ознаки одного вікна за його агрегатами ребер.

    weight задає схему ваг для lambda1_w; структурні ознаки завжди рахуються на A_bin.
    victim_top1 / victim_top3 — IP з найбільшими за модулем компонентами v₁. У top3
    не більше трьох адрес, а для вікна з менш ніж трьома вершинами — менше; порожній
    список означає, що локалізувати нічого (victim_top1 тоді 0, але 0 — це законний
    uint32, тому ознакою «нічого» є саме порожній top3).
    n_nodes і n_edges беруться з матриці, тобто описують той самий граф, на якому
    обчислені ознаки.
    """
    A_bin, nodes = build_adjacency(edges, weight="bin")
    A_w, _ = build_adjacency(edges, weight=weight)
    lam1_bin, v1 = spectral.principal_eigenpair(A_bin)
    vals = spectral.top_eigenvalues(A_bin, k=2)
    if v1.size:
        # стабільний порядок: компоненти v₁ у зірці відрізняються на ~1e-17, тому
        # нестабільне сортування давало б різний top3 на різних збірках BLAS
        order = np.lexsort((nodes, -np.round(np.abs(v1), 12)))[:3]
        top3 = [int(nodes[i]) for i in order]
    else:
        top3 = []
    return {
        "lambda1_bin": float(lam1_bin),
        "lambda1_w": float(spectral.top_eigenvalues(A_w, k=1)[0]),
        "gap_bin": float(vals[0] - vals[1]),
        "ipr_v1": spectral.ipr(v1),
        "lambda2_lsym": spectral.lambda2_normalized_laplacian(A_bin),
        "n_nodes": int(A_bin.shape[0]),
        "n_edges": int(A_bin.nnz // 2),
        "victim_top1": top3[0] if top3 else 0,
        "victim_top3": top3,
    }
```

- [ ] **Крок 4: Запустити тести, переконатися, що проходять**

```bash
.venv/bin/pytest tests/test_graph.py tests/test_features.py -q
```

Очікується: `17 passed`.

- [ ] **Крок 5: Коміт**

```bash
git add src/specad/ipaddr.py src/specad/graph.py src/specad/features.py tests/test_graph.py tests/test_features.py
git commit -m "Додано побудову матриці суміжності вікна та збірку ознак" -m "Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>"
```

---

### Задача 3: Агрегація потоку пакетів у вікна

**Файли:**
- Створити: `src/specad/windowing.py`
- Тест: `tests/test_windowing.py`

**Інтерфейси:**
- Споживає: нічого з попередніх задач.
- Віддає: `shannon_entropy(counts) -> float`, `iter_window_aggregates(records, ts0, dt) -> Iterator[tuple[pd.DataFrame, dict]]`, `aggregate(records, ts0, dt) -> tuple[pd.DataFrame, pd.DataFrame]`. Запис потоку — кортеж `(ts: float, src: int, dst: int, length: int)`.

- [ ] **Крок 1: Написати тест, що падає**

`tests/test_windowing.py`:

```python
"""Агрегація пакетів у ребра вікон і підсумки вікон."""
import numpy as np
import pytest

from specad.ipaddr import ip_to_int
from specad.windowing import aggregate, iter_window_aggregates, shannon_entropy

A = ip_to_int("10.0.0.1")
B = ip_to_int("10.0.0.2")
C = ip_to_int("10.0.0.3")
TS0 = 1000.0
DT = 10.0


def test_shannon_entropy():
    assert shannon_entropy([]) == 0.0
    assert shannon_entropy([5]) == 0.0
    assert np.isclose(shannon_entropy([2, 2]), 1.0)
    assert np.isclose(shannon_entropy([2, 1, 1]), 1.5)
    assert np.isclose(shannon_entropy([3, 1]), 0.8112781, rtol=1e-6)


def test_both_directions_collapse_into_one_edge():
    edges, windows = aggregate(
        [(1000.0, A, B, 100), (1001.0, B, A, 200)], ts0=TS0, dt=DT
    )
    assert len(edges) == 1
    row = edges.iloc[0]
    assert (row["ip_a"], row["ip_b"]) == (A, B)
    assert row["packets"] == 2 and row["bytes"] == 300
    assert windows.iloc[0]["n_edges"] == 1 and windows.iloc[0]["n_nodes"] == 2


def test_entropies_use_direction_before_it_is_collapsed():
    records = [
        (1000.0, A, B, 10),
        (1001.0, A, B, 10),
        (1002.0, B, A, 10),
        (1003.0, A, C, 10),
    ]
    _, windows = aggregate(records, ts0=TS0, dt=DT)
    w = windows.iloc[0]
    assert np.isclose(w["entropy_src"], 0.8112781, rtol=1e-6)  # A:3, B:1
    assert np.isclose(w["entropy_dst"], 1.5, rtol=1e-6)  # B:2, A:1, C:1
    assert w["packets"] == 4 and w["bytes"] == 40


def test_window_boundary_is_left_closed():
    edges, windows = aggregate(
        [(1009.999, A, B, 1), (1010.0, A, C, 1)], ts0=TS0, dt=DT
    )
    assert edges["window_id"].tolist() == [0, 1]
    assert windows["window_id"].tolist() == [0, 1]
    assert windows["win_start_ts"].tolist() == [1000.0, 1010.0]


def test_windows_without_packets_are_still_emitted():
    edges, windows = aggregate(
        [(1000.0, A, B, 1), (1035.0, A, B, 1)], ts0=TS0, dt=DT
    )
    assert windows["window_id"].tolist() == [0, 1, 2, 3]
    assert windows["packets"].tolist() == [1, 0, 0, 1]
    assert windows["n_nodes"].tolist() == [2, 0, 0, 2]
    assert edges["window_id"].tolist() == [0, 3]


def test_late_packet_is_counted_in_current_window_and_tallied():
    edges, windows = aggregate(
        [(1015.0, A, B, 1), (1002.0, A, C, 1)], ts0=TS0, dt=DT
    )
    assert windows["window_id"].tolist() == [1]
    assert windows.iloc[0]["late_packets"] == 1
    assert windows.iloc[0]["packets"] == 2
    assert sorted(edges["ip_b"].tolist()) == sorted([B, C])
    # ребро запізнілого пакета має лежати саме в поточному вікні
    assert edges["window_id"].tolist() == [1, 1]
    assert windows.iloc[0]["n_edges"] == 2


def test_n_nodes_counts_only_vertices_of_the_graph():
    # адреса, яка лише надсилала пакети сама собі, вершиною графа не стає
    edges, windows = aggregate(
        [(1000.0, A, B, 10), (1001.0, C, C, 10)], ts0=TS0, dt=DT
    )
    assert len(edges) == 1
    w = windows.iloc[0]
    assert w["n_nodes"] == 2 and w["n_edges"] == 1
    assert w["self_loop_packets"] == 1


def test_entropies_include_self_loop_packets():
    # петля ребра не дає, але в розподілах адрес присутня; джерело петлі (C) інше, ніж
    # у звичайного пакета, інакше тест не ловив би її втрату саме в розподілі джерел
    _, windows = aggregate([(1000.0, C, C, 50), (1001.0, A, B, 10)], ts0=TS0, dt=DT)
    w = windows.iloc[0]
    assert np.isclose(w["entropy_src"], 1.0)  # джерела C і A по разу
    assert np.isclose(w["entropy_dst"], 1.0)  # отримувачі C і B по разу


def test_packet_length_is_coerced_to_python_int():
    # numpy-скаляр переповнив би лічильник: два np.int32(2**31 - 1) дають -2
    big = np.int32(2**31 - 1)
    _, windows = aggregate([(1000.0, A, B, big), (1001.0, A, B, big)], ts0=TS0, dt=DT)
    assert windows.iloc[0]["bytes"] == 2 * (2**31 - 1)


def test_absurd_time_gap_is_rejected_instead_of_making_millions_of_windows():
    records = [(1000.0, A, B, 1), (1000.0 + DT * 20_000, A, B, 1)]
    with pytest.raises(ValueError, match="порожніх вікон"):
        aggregate(records, ts0=TS0, dt=DT)
    # у межах дозволеного розриву все працює як раніше
    edges, windows = aggregate(
        [(1000.0, A, B, 1), (1000.0 + DT * 5, A, B, 1)], ts0=TS0, dt=DT, max_gap_windows=10
    )
    assert windows["window_id"].tolist() == [0, 1, 2, 3, 4, 5]


def test_non_positive_window_length_is_rejected():
    with pytest.raises(ValueError, match="додатною"):
        aggregate([(1000.0, A, B, 1)], ts0=TS0, dt=0.0)


def test_self_loop_packets_make_no_edge_but_count_in_the_window():
    edges, windows = aggregate(
        [(1000.0, A, A, 50), (1001.0, A, B, 10)], ts0=TS0, dt=DT
    )
    assert len(edges) == 1 and (edges.iloc[0]["ip_a"], edges.iloc[0]["ip_b"]) == (A, B)
    w = windows.iloc[0]
    assert w["self_loop_packets"] == 1
    assert w["packets"] == 2 and w["bytes"] == 60
    assert w["n_nodes"] == 2 and w["n_edges"] == 1


def test_window_table_dtypes_match_the_data_contract():
    _, windows = aggregate([(1000.0, A, B, 10)], ts0=TS0, dt=DT)
    for column in ("window_id", "n_nodes", "n_edges", "late_packets", "self_loop_packets"):
        assert str(windows[column].dtype) == "int32", column
    assert str(windows["packets"].dtype) == "int64"
    assert str(windows["win_start_ts"].dtype) == "float64"


def test_entropy_of_a_single_source_is_positive_zero():
    _, windows = aggregate([(1000.0, A, B, 10)], ts0=TS0, dt=DT)
    entropy = windows.iloc[0]["entropy_src"]
    assert entropy == 0.0 and not np.signbit(entropy)


def test_iterator_yields_one_pair_per_window():
    out = list(iter_window_aggregates([(1000.0, A, B, 1), (1012.0, A, C, 1)], TS0, DT))
    assert [summary["window_id"] for _, summary in out] == [0, 1]
    assert all(set(df.columns) >= {"window_id", "win_start_ts", "ip_a", "ip_b", "packets", "bytes"} for df, _ in out)
```

- [ ] **Крок 2: Запустити тест, переконатися, що падає**

```bash
.venv/bin/pytest tests/test_windowing.py -q
```

Очікується: `ModuleNotFoundError: No module named 'specad.windowing'`.

- [ ] **Крок 3: Реалізувати `src/specad/windowing.py`**

```python
"""Агрегація потоку пакетів у ребра вікон та підсумки вікон.

Потік обробляється строго потоково: у пам'яті живе лише одне вікно, тому денний PCAP
на 10+ ГБ проходить за один раз. Пакети вважаються впорядкованими за часом майже всюди;
пакет із часом раніше поточного вікна зараховується до поточного вікна і додатково
враховується в late_packets, щоб такі випадки не зникали тихо.
"""

from __future__ import annotations

from typing import Iterable, Iterator

import numpy as np
import pandas as pd

WINDOW_DTYPES = {
    "window_id": "int32",
    "win_start_ts": "float64",
    "packets": "int64",
    "bytes": "int64",
    "n_nodes": "int32",
    "n_edges": "int32",
    "entropy_src": "float64",
    "entropy_dst": "float64",
    "late_packets": "int32",
    "self_loop_packets": "int32",
}
"""Типи колонок підсумків вікна за контрактом даних (dict зберігає й порядок колонок)."""

WINDOW_COLUMNS = tuple(WINDOW_DTYPES)

MAX_GAP_WINDOWS = 10_000
"""Скільки порожніх вікон поспіль допускається.

Один пакет із хибним часом (а в реальних захопленнях вони бувають) інакше створює
десятки мільйонів порожніх вікон і згортає решту файлу в одне вікно як «запізнілу»:
збій видно лише за лічильником late_packets. Межа перетворює це на явну помилку.
"""


def shannon_entropy(counts: Iterable[int]) -> float:
    """Ентропія Шеннона (у бітах) розподілу, заданого лічильниками."""
    c = np.fromiter((x for x in counts if x > 0), dtype=np.float64)
    if c.size == 0:
        return 0.0
    p = c / c.sum()
    # додавання нуля прибирає -0.0, яке виходить для розподілу з одного значення
    return float(-(p * np.log2(p)).sum()) + 0.0


def _edges_frame(window_id: int, start_ts: float, edges: dict) -> pd.DataFrame:
    """Словник ребер вікна → таблиця за контрактом даних."""
    keys = list(edges.keys())
    return pd.DataFrame(
        {
            "window_id": np.full(len(keys), window_id, dtype=np.int32),
            "win_start_ts": np.full(len(keys), start_ts, dtype=np.float64),
            "ip_a": np.array([k[0] for k in keys], dtype=np.uint32),
            "ip_b": np.array([k[1] for k in keys], dtype=np.uint32),
            "packets": np.array([edges[k][0] for k in keys], dtype=np.int32),
            "bytes": np.array([edges[k][1] for k in keys], dtype=np.int64),
        }
    )


def _summary(
    window_id: int,
    start_ts: float,
    edges: dict,
    src_counts: dict,
    dst_counts: dict,
    packets: int,
    total_bytes: int,
    late: int,
    self_loops: int,
) -> dict:
    """Підсумок одного вікна за його лічильниками."""
    # n_nodes і n_edges рахуються з ребер, щоб описувати той самий граф, що й ознаки:
    # адреса, яка лише надсилала пакети сама собі, вершиною графа не стає
    nodes = {ip for pair in edges for ip in pair}
    return {
        "window_id": int(window_id),
        "win_start_ts": float(start_ts),
        "packets": int(packets),
        "bytes": int(total_bytes),
        "n_nodes": len(nodes),
        "n_edges": len(edges),
        "entropy_src": shannon_entropy(src_counts.values()),
        "entropy_dst": shannon_entropy(dst_counts.values()),
        "late_packets": int(late),
        "self_loop_packets": int(self_loops),
    }


def iter_window_aggregates(
    records: Iterable[tuple[float, int, int, int]],
    ts0: float,
    dt: float,
    max_gap_windows: int = MAX_GAP_WINDOWS,
) -> Iterator[tuple[pd.DataFrame, dict]]:
    """Потоково віддає (ребра вікна, підсумок вікна) для кожного вікна, включно з порожніми.

    ts0 має бути не пізніше за час першого запису, інакше перші вікна дістануть
    від'ємні номери. Скрипт етапу 1 бере ts0 саме з першого пакета файлу.
    Розрив більший за max_gap_windows порожніх вікон вважається хибним часом у файлі
    і підіймає ValueError, а не мовчки породжує мільйони вікон.
    """
    if dt <= 0:
        raise ValueError(f"довжина вікна має бути додатною, отримано dt={dt!r}")
    cur: int | None = None
    edges: dict[tuple[int, int], list[int]] = {}
    src_counts: dict[int, int] = {}
    dst_counts: dict[int, int] = {}
    packets = 0
    total_bytes = 0
    late = 0
    self_loops = 0

    for ts, src, dst, length in records:
        length = int(length)  # numpy-скаляр тут призвів би до переповнення лічильника байтів
        wid = int((ts - ts0) // dt)
        if cur is None:
            cur = wid
        elif wid - cur > max_gap_windows:
            raise ValueError(
                f"пакет із часом {ts!r} потрапляє у вікно {wid}, а поточне — {cur}: "
                f"це {wid - cur} порожніх вікон поспіль при межі {max_gap_windows}. "
                "Найімовірніше, у файлі є пакет із хибним часом"
            )
        elif wid > cur:
            yield (
                _edges_frame(cur, ts0 + cur * dt, edges),
                _summary(cur, ts0 + cur * dt, edges, src_counts, dst_counts, packets, total_bytes, late, self_loops),
            )
            for empty_id in range(cur + 1, wid):
                yield (
                    _edges_frame(empty_id, ts0 + empty_id * dt, {}),
                    _summary(empty_id, ts0 + empty_id * dt, {}, {}, {}, 0, 0, 0, 0),
                )
            edges, src_counts, dst_counts = {}, {}, {}
            packets, total_bytes, late, self_loops = 0, 0, 0, 0
            cur = wid
        elif wid < cur:
            late += 1

        if src == dst:
            # пакет на самого себе не описує взаємодії: ребра не дає, але в обсяг вікна входить
            self_loops += 1
        else:
            key = (src, dst) if src < dst else (dst, src)
            slot = edges.get(key)
            if slot is None:
                edges[key] = [1, length]
            else:
                slot[0] += 1
                slot[1] += length
        src_counts[src] = src_counts.get(src, 0) + 1
        dst_counts[dst] = dst_counts.get(dst, 0) + 1
        packets += 1
        total_bytes += length

    if cur is not None:
        yield (
            _edges_frame(cur, ts0 + cur * dt, edges),
            _summary(cur, ts0 + cur * dt, edges, src_counts, dst_counts, packets, total_bytes, late, self_loops),
        )


def aggregate(
    records: Iterable[tuple[float, int, int, int]],
    ts0: float,
    dt: float,
    max_gap_windows: int = MAX_GAP_WINDOWS,
) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Зручна обгортка для тестів і малих файлів: усі вікна в двох таблицях."""
    edge_frames: list[pd.DataFrame] = []
    summaries: list[dict] = []
    for edges_df, summary in iter_window_aggregates(records, ts0, dt, max_gap_windows):
        if len(edges_df):
            edge_frames.append(edges_df)
        summaries.append(summary)
    edges = (
        pd.concat(edge_frames, ignore_index=True)
        if edge_frames
        else _edges_frame(0, ts0, {})
    )
    windows = pd.DataFrame(summaries, columns=list(WINDOW_COLUMNS)).astype(WINDOW_DTYPES)
    return edges, windows
```

- [ ] **Крок 4: Запустити тест, переконатися, що проходить**

```bash
.venv/bin/pytest tests/test_windowing.py -q
```

Очікується: `15 passed`.

- [ ] **Крок 5: Коміт**

```bash
git add src/specad/windowing.py tests/test_windowing.py
git commit -m "Додано потокову агрегацію пакетів у вікна" -m "Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>"
```

---

### Задача 4: Читання PCAP і CLI етапу 1

**Файли:**
- Створити: `src/specad/io_pcap.py`
- Створити: `scripts/extract_edges.py`
- Тест: `tests/test_io_pcap.py`, `tests/test_extract_edges_cli.py`

**Інтерфейси:**
- Споживає: `iter_window_aggregates` із задачі 3.
- Віддає: `iter_packets(path) -> Iterator[tuple[float, int, int, int]]`, CLI `scripts/extract_edges.py --pcap ... --day ... --dt 30 --out-dir data [--max-packets N]`, схеми `EDGE_SCHEMA`, `WINDOW_SCHEMA` у скрипті.

- [ ] **Крок 1: Написати тести, що падають**

`tests/test_io_pcap.py`:

```python
"""Читання PCAP: беремо лише IPv4, решту пропускаємо."""
import inspect
import socket

import dpkt
import pytest

from specad import io_pcap
from specad.io_pcap import iter_packets
from specad.ipaddr import ip_to_int


def ip_packet(src: str, dst: str) -> bytes:
    ip = dpkt.ip.IP(
        src=socket.inet_aton(src),
        dst=socket.inet_aton(dst),
        p=dpkt.ip.IP_PROTO_TCP,
        data=dpkt.tcp.TCP(sport=40000, dport=80),
    )
    ip.len = len(bytes(ip))
    eth = dpkt.ethernet.Ethernet(
        src=b"\x00\x01\x02\x03\x04\x05",
        dst=b"\x06\x07\x08\x09\x0a\x0b",
        type=dpkt.ethernet.ETH_TYPE_IP,
        data=ip,
    )
    return bytes(eth)


def arp_packet() -> bytes:
    eth = dpkt.ethernet.Ethernet(
        src=b"\x00\x01\x02\x03\x04\x05",
        dst=b"\xff\xff\xff\xff\xff\xff",
        type=dpkt.ethernet.ETH_TYPE_ARP,
        data=dpkt.arp.ARP(),
    )
    return bytes(eth)


def write_pcap(path, packets):
    with open(path, "wb") as fh:
        writer = dpkt.pcap.Writer(fh)
        for ts, buf in packets:
            writer.writepkt(buf, ts=ts)


def test_reads_ipv4_and_skips_arp(tmp_path):
    p = tmp_path / "sample.pcap"
    write_pcap(
        p,
        [
            (1000.0, ip_packet("10.0.0.1", "10.0.0.2")),
            (1000.5, arp_packet()),
            (1001.0, ip_packet("10.0.0.2", "10.0.0.1")),
        ],
    )
    records = list(iter_packets(p))
    assert len(records) == 2
    ts, src, dst, length = records[0]
    assert ts == 1000.0
    assert src == ip_to_int("10.0.0.1") and dst == ip_to_int("10.0.0.2")
    assert length == len(ip_packet("10.0.0.1", "10.0.0.2"))
    assert records[1][1] == ip_to_int("10.0.0.2")


def test_is_a_generator_not_a_list(tmp_path):
    p = tmp_path / "sample.pcap"
    write_pcap(p, [(1.0, ip_packet("10.0.0.1", "10.0.0.2"))])
    gen = iter_packets(p)
    assert inspect.isgenerator(gen)
    assert next(gen)[1] == ip_to_int("10.0.0.1")


def test_corruption_far_from_the_end_is_not_hidden(tmp_path, monkeypatch):
    # рішення приймається за позицією у файлі: NeedData далеко від кінця — це
    # пошкодження, і проковтнути його означало б тихо втратити решту пакетів.
    # Читач підміняється, бо зібрати справді пошкоджений pcapng у тесті надто крихко.
    p = tmp_path / "big.pcap"
    write_pcap(p, [(1.0, ip_packet("10.0.0.1", "10.0.0.2"))])
    with open(p, "ab") as fh:
        fh.write(b"\x00" * (io_pcap.MAX_RECORD_BYTES + 1024))

    class FailingReader:
        def __iter__(self):
            return self

        def __next__(self):
            raise dpkt.NeedData("перерваний блок")

    monkeypatch.setattr(io_pcap, "_reader", lambda fh: FailingReader())
    with pytest.raises(dpkt.NeedData):
        list(iter_packets(p))


def test_truncated_tail_is_treated_as_end_of_file(tmp_path, capsys):
    # одна зіпсована кінцівка не повинна валити багатогодинний прохід по денному PCAP
    p = tmp_path / "truncated.pcap"
    write_pcap(p, [(1.0, ip_packet("10.0.0.1", "10.0.0.2"))])
    with open(p, "ab") as fh:
        fh.write(b"\x00\x01\x02\x03\x04\x05\x06")
    records = list(iter_packets(p))
    assert len(records) == 1
    assert "обривається" in capsys.readouterr().err
```

`tests/test_extract_edges_cli.py`:

```python
"""CLI етапу 1 має покласти на диск два parquet із правильними схемами."""
import subprocess
import sys
from pathlib import Path

import pandas as pd
import pyarrow.parquet as pq

from specad.ipaddr import ip_to_int
from tests.test_io_pcap import ip_packet, write_pcap

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "extract_edges.py"


def run_cli(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True)


def test_cli_writes_edges_and_windows(tmp_path):
    pcap = tmp_path / "monday.pcap"
    write_pcap(
        pcap,
        [
            (1000.0, ip_packet("10.0.0.1", "10.0.0.2")),
            (1001.0, ip_packet("10.0.0.1", "10.0.0.3")),
            (1042.0, ip_packet("10.0.0.1", "10.0.0.2")),
        ],
    )
    out = tmp_path / "data"
    proc = run_cli("--pcap", str(pcap), "--day", "monday", "--dt", "30", "--out-dir", str(out))
    assert proc.returncode == 0, proc.stderr

    edges_path = out / "edges" / "monday_w30.parquet"
    windows_path = out / "windows" / "monday_w30.parquet"
    edges = pd.read_parquet(edges_path)
    windows = pd.read_parquet(windows_path)

    assert edges["window_id"].tolist() == [0, 0, 1]
    assert str(edges["ip_a"].dtype) == "uint32" and str(edges["bytes"].dtype) == "int64"
    assert windows["window_id"].tolist() == [0, 1]
    assert windows["packets"].tolist() == [2, 1]
    assert windows["n_nodes"].tolist() == [3, 2]
    assert set(edges["ip_a"]) == {ip_to_int("10.0.0.1")}
    # схеми на диску мусять дослівно відповідати контракту даних
    from importlib.util import module_from_spec, spec_from_file_location

    spec = spec_from_file_location("extract_edges", SCRIPT)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    assert pq.read_schema(edges_path).equals(module.EDGE_SCHEMA)
    assert pq.read_schema(windows_path).equals(module.WINDOW_SCHEMA)
    assert module.WINDOW_SCHEMA.names == list(module.WINDOW_COLUMNS)
    assert not list(out.glob("**/*.tmp"))


def test_fractional_window_length_gets_its_own_file_name(tmp_path):
    pcap = tmp_path / "monday.pcap"
    write_pcap(pcap, [(1000.0, ip_packet("10.0.0.1", "10.0.0.2"))])
    out = tmp_path / "data"
    assert run_cli("--pcap", str(pcap), "--day", "d", "--dt", "0.5", "--out-dir", str(out)).returncode == 0
    assert run_cli("--pcap", str(pcap), "--day", "d", "--dt", "0.9", "--out-dir", str(out)).returncode == 0
    names = sorted(path.name for path in (out / "edges").iterdir())
    assert names == ["d_w0.5.parquet", "d_w0.9.parquet"]


def test_unreadable_pcap_leaves_no_output_directories(tmp_path):
    out = tmp_path / "data"
    proc = run_cli("--pcap", str(tmp_path / "missing.pcap"), "--day", "d", "--out-dir", str(out))
    assert proc.returncode != 0
    assert not out.exists()


def test_invalid_arguments_are_rejected_by_argparse(tmp_path):
    pcap = tmp_path / "monday.pcap"
    write_pcap(pcap, [(1000.0, ip_packet("10.0.0.1", "10.0.0.2"))])
    out = tmp_path / "data"
    for bad in (("--dt", "0"), ("--dt", "nan"), ("--max-packets", "-1")):
        proc = run_cli("--pcap", str(pcap), "--day", "d", *bad, "--out-dir", str(out))
        # код 2 і назва опції у stderr означають, що це саме наша перевірка,
        # а не випадковий виняток десь глибше
        assert proc.returncode == 2, bad
        assert bad[0] in proc.stderr, bad
    assert not out.exists()


def test_cli_warns_when_many_packets_are_out_of_time_order(tmp_path):
    # частка запізнілих пакетів — єдиний симптом зсуву часу, замалого для межі розриву
    pcap = tmp_path / "skewed.pcap"
    write_pcap(
        pcap,
        [
            (1015.0, ip_packet("10.0.0.1", "10.0.0.2")),
            (1002.0, ip_packet("10.0.0.1", "10.0.0.3")),
        ],
    )
    out = tmp_path / "data"
    proc = run_cli("--pcap", str(pcap), "--day", "d", "--dt", "10", "--out-dir", str(out))
    assert proc.returncode == 0, proc.stderr
    assert "не в порядку часу" in proc.stderr


def test_failed_run_leaves_neither_partial_nor_temporary_files(tmp_path):
    # розрив у часі понад межу: прогін має впасти, не лишивши по собі нічого
    pcap = tmp_path / "broken.pcap"
    write_pcap(
        pcap,
        [
            (1000.0, ip_packet("10.0.0.1", "10.0.0.2")),
            (1000.0 + 30.0 * 20_000, ip_packet("10.0.0.1", "10.0.0.3")),
        ],
    )
    out = tmp_path / "data"
    proc = run_cli("--pcap", str(pcap), "--day", "d", "--dt", "30", "--out-dir", str(out))
    assert proc.returncode != 0
    assert not list(out.glob("**/*.parquet"))
    assert not list(out.glob("**/*.tmp"))
```

- [ ] **Крок 2: Запустити тести, переконатися, що падають**

```bash
.venv/bin/pytest tests/test_io_pcap.py tests/test_extract_edges_cli.py -q
```

Очікується: `ModuleNotFoundError: No module named 'specad.io_pcap'`.

- [ ] **Крок 3: Реалізувати `src/specad/io_pcap.py`**

```python
"""Потокове читання PCAP/PCAPNG: віддаємо лише IPv4-пакети."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import BinaryIO, Iterator

import dpkt

PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"

MAX_RECORD_BYTES = 262_144
"""Скільки байтів наприкінці файлу ще може займати обрізаний запис.

Якщо після відмови читача лишається більше, це пошкодження всередині файлу, а не його
кінець: проковтнути решту означало б тихо втратити дані (у pcapng саме так гублилося
дві третини пакетів).
"""


def _reader(fh: BinaryIO):
    """PCAP чи PCAPNG — визначаємо за магічними байтами."""
    magic = fh.read(4)
    fh.seek(0)
    if magic == PCAPNG_MAGIC:
        return dpkt.pcapng.Reader(fh)
    return dpkt.pcap.Reader(fh)


def iter_packets(path: str | Path) -> Iterator[tuple[float, int, int, int]]:
    """Віддає (ts, src_ip, dst_ip, length) для кожного IPv4-пакета файлу.

    length — довжина збереженого кадру; якщо захоплення робилося з обрізанням
    (snaplen), вона менша за розмір кадру на дроті. Не-IPv4 (ARP, IPv6) і кадри,
    які не розбираються, пропускаються. Обрізаний останній запис файлу трактується
    як кінець файлу з попередженням: інакше одна зіпсована кінцівка валила б
    багатогодинний прохід по денному PCAP.
    """
    with open(path, "rb") as fh:
        size = os.fstat(fh.fileno()).st_size
        records = iter(_reader(fh))
        while True:
            try:
                ts, buf = next(records)
            except StopIteration:
                break
            except dpkt.NeedData:
                if size - fh.tell() > MAX_RECORD_BYTES:
                    raise  # пошкодження всередині файлу, а не обрізана кінцівка
                print(
                    f"попередження: {path} обривається на неповному записі, читання спинено",
                    file=sys.stderr,
                )
                break
            try:
                eth = dpkt.ethernet.Ethernet(buf)
            except (dpkt.UnpackError, IndexError):
                continue
            ip = eth.data
            if not isinstance(ip, dpkt.ip.IP) or ip.v != 4:
                continue
            yield (
                float(ts),
                int.from_bytes(ip.src, "big"),
                int.from_bytes(ip.dst, "big"),
                len(buf),
            )
```

- [ ] **Крок 4: Реалізувати `scripts/extract_edges.py`**

```python
#!/usr/bin/env python3
"""Етап 1: PCAP → агрегати ребер по вікнах і підсумки вікон.

Приклад:
    .venv/bin/python scripts/extract_edges.py \
        --pcap data/raw/Monday-WorkingHours.pcap --day monday --dt 30
"""

from __future__ import annotations

import argparse
import itertools
import os
import sys
import time
from pathlib import Path

import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from specad.io_pcap import iter_packets  # noqa: E402
from specad.windowing import WINDOW_COLUMNS, WINDOW_DTYPES, iter_window_aggregates  # noqa: E402

EDGE_SCHEMA = pa.schema(
    [
        ("window_id", pa.int32()),
        ("win_start_ts", pa.float64()),
        ("ip_a", pa.uint32()),
        ("ip_b", pa.uint32()),
        ("packets", pa.int32()),
        ("bytes", pa.int64()),
    ]
)

ARROW_BY_DTYPE = {"int32": pa.int32(), "int64": pa.int64(), "float64": pa.float64()}

# схема походить від WINDOW_DTYPES, щоб не розходитися з контрактом двома списками
WINDOW_SCHEMA = pa.schema([(name, ARROW_BY_DTYPE[dtype]) for name, dtype in WINDOW_DTYPES.items()])


def main() -> None:
    ap = argparse.ArgumentParser(description="PCAP → агрегати ребер по вікнах")
    ap.add_argument("--pcap", required=True, help="шлях до PCAP/PCAPNG")
    ap.add_argument("--day", required=True, help="мітка дня, напр. monday")
    ap.add_argument("--dt", type=float, default=30.0, help="довжина вікна в секундах")
    ap.add_argument("--out-dir", default="data", help="куди писати edges/ і windows/")
    ap.add_argument(
        "--max-packets",
        type=int,
        default=0,
        help="обробити лише перші N пакетів (0 — усі); для швидких перевірок",
    )
    args = ap.parse_args()
    if not args.dt > 0:  # not (>0), а не <=0: так відсікається й nan
        ap.error("--dt має бути додатним числом")
    if args.max_packets < 0:
        ap.error("--max-packets не може бути від'ємним")

    records = iter_packets(args.pcap)
    if args.max_packets:
        records = itertools.islice(records, args.max_packets)
    try:
        first = next(records)
    except StopIteration:
        raise SystemExit("у файлі немає IPv4-пакетів")
    ts0 = first[0]
    records = itertools.chain([first], records)

    # каталоги створюємо лише після того, як файл справді читається: інакше
    # хибний шлях до PCAP лишав би по собі порожні edges/ і windows/
    out_dir = Path(args.out_dir)
    (out_dir / "edges").mkdir(parents=True, exist_ok=True)
    (out_dir / "windows").mkdir(parents=True, exist_ok=True)
    # :g, а не int(): інакше --dt 0.5 і --dt 0.9 дали б однакову назву файлу
    tag = f"{args.day}_w{args.dt:g}"
    edges_path = out_dir / "edges" / f"{tag}.parquet"
    windows_path = out_dir / "windows" / f"{tag}.parquet"

    # пишемо у тимчасові файли й перейменовуємо в кінці: інакше збій на середині
    # лишав би половинчасту таблицю ребер під кінцевим іменем, і вона б тихо
    # поєдналася зі старою таблицею вікон від попереднього прогону
    edges_tmp = edges_path.with_name(edges_path.name + ".tmp")
    windows_tmp = windows_path.with_name(windows_path.name + ".tmp")

    summaries: list[dict] = []
    started = time.monotonic()
    try:
        with pq.ParquetWriter(edges_tmp, EDGE_SCHEMA, compression="zstd") as writer:
            for edges_df, summary in iter_window_aggregates(records, ts0, args.dt):
                if len(edges_df):
                    writer.write_table(
                        pa.Table.from_pandas(edges_df, schema=EDGE_SCHEMA, preserve_index=False)
                    )
                summaries.append(summary)
                if len(summaries) % 200 == 0:
                    done = len(summaries)
                    print(
                        f"{done} вікон, {time.monotonic() - started:.0f} с",
                        file=sys.stderr,
                        flush=True,
                    )

        windows = pd.DataFrame(summaries, columns=list(WINDOW_COLUMNS)).astype(WINDOW_DTYPES)
        pq.write_table(
            pa.Table.from_pandas(windows, schema=WINDOW_SCHEMA, preserve_index=False),
            windows_tmp,
            compression="zstd",
        )
    except BaseException:
        # по собі не лишаємо половинчастих .tmp, а кінцеві файли попереднього прогону цілі
        for leftover in (edges_tmp, windows_tmp):
            leftover.unlink(missing_ok=True)
        raise

    os.replace(edges_tmp, edges_path)
    os.replace(windows_tmp, windows_path)
    total_late = int(windows["late_packets"].sum())
    total_packets = int(windows["packets"].sum())
    if total_packets and total_late > 0.01 * total_packets:
        print(
            f"попередження: {total_late} з {total_packets} пакетів прийшли не в порядку часу "
            "(понад 1 %): найімовірніше, у файлі є зсув часу",
            file=sys.stderr,
        )
    print(
        f"готово: {len(windows)} вікон, {total_packets} пакетів, "
        f"запізнілих {total_late}; {edges_path}, {windows_path}"
    )


if __name__ == "__main__":
    main()
```

- [ ] **Крок 5: Запустити тести, переконатися, що проходять**

```bash
.venv/bin/pytest tests/test_io_pcap.py tests/test_extract_edges_cli.py -q
```

Очікується: `10 passed`. Якщо CLI-тест не знаходить `tests.test_io_pcap` — додати порожній `tests/__init__.py` і повторити.

- [ ] **Крок 6: Коміт**

```bash
git add src/specad/io_pcap.py scripts/extract_edges.py tests/test_io_pcap.py tests/test_extract_edges_cli.py tests/__init__.py
git commit -m "Додано читання PCAP і CLI етапу 1" -m "Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>"
```

---

### Задача 5: Синтетична інжекція DDoS

**Файли:**
- Створити: `src/specad/injection.py`
- Тест: `tests/test_injection.py`

**Інтерфейси:**
- Споживає: `ip_to_int` із задачі 2; контракт таблиці ребер із задачі 3.
- Віддає: `InjectionConfig` (поля `scenario`, `n_bots`, `volume_ratio`, `victim`, `duration`, `bytes_per_packet`, `seed`), `SCENARIO_DEFAULTS`, `config_for(scenario, n_bots, victim, **over) -> InjectionConfig`, `bot_ips(n_bots, seed, exclude) -> np.ndarray`, `choose_start_windows(windows, n_positions, duration, seed) -> list[int]`, `inject(edges, cfg, start_window, median_packets) -> pd.DataFrame`.

- [ ] **Крок 1: Написати тест, що падає**

`tests/test_injection.py`:

```python
"""Синтетична інжекція DDoS на рівні агрегатів ребер вікна."""
import numpy as np
import pandas as pd
import pytest

from specad.injection import (
    SCENARIO_DEFAULTS,
    bot_ips,
    choose_start_windows,
    config_for,
    inject,
)
from specad.ipaddr import ip_to_int

VICTIM = ip_to_int("192.168.10.50")


def background(n_windows: int = 10) -> pd.DataFrame:
    """Простий фон: у кожному вікні одне ребро 10.0.0.1 ↔ жертва на 100 пакетів."""
    a = min(ip_to_int("10.0.0.1"), VICTIM)
    b = max(ip_to_int("10.0.0.1"), VICTIM)
    return pd.DataFrame(
        {
            "window_id": np.arange(n_windows, dtype=np.int32),
            "win_start_ts": 1000.0 + 30.0 * np.arange(n_windows),
            "ip_a": np.full(n_windows, a, dtype=np.uint32),
            "ip_b": np.full(n_windows, b, dtype=np.uint32),
            "packets": np.full(n_windows, 100, dtype=np.int32),
            "bytes": np.full(n_windows, 60000, dtype=np.int64),
        }
    )


def test_bot_ips_are_unique_and_outside_background():
    exclude = {ip_to_int("198.18.0.7")}
    ips = bot_ips(500, seed=0, exclude=exclude)
    assert ips.size == 500
    assert len(set(ips.tolist())) == 500
    assert ip_to_int("198.18.0.7") not in set(ips.tolist())
    lo, hi = ip_to_int("198.18.0.0"), ip_to_int("198.19.255.255")
    assert all(lo <= int(ip) <= hi for ip in ips)


def test_bot_ips_are_reproducible():
    assert bot_ips(50, seed=7, exclude=set()).tolist() == bot_ips(50, seed=7, exclude=set()).tolist()
    assert bot_ips(50, seed=7, exclude=set()).tolist() != bot_ips(50, seed=8, exclude=set()).tolist()


def test_inject_adds_one_edge_per_bot_in_each_affected_window():
    cfg = config_for("S1", n_bots=40, victim=VICTIM, duration=2)
    out = inject(background(), cfg, start_window=3, median_packets=100.0)
    added = out[out["ip_a"].isin(bot_ips(40, cfg.seed, set())) | out["ip_b"].isin(bot_ips(40, cfg.seed, set()))]
    assert sorted(added["window_id"].unique().tolist()) == [3, 4]
    assert len(added) == 80
    assert len(out) == len(background()) + 80


def test_injected_volume_follows_volume_ratio():
    cfg = config_for("S1", n_bots=20, victim=VICTIM, volume_ratio=2.0)
    out = inject(background(), cfg, start_window=0, median_packets=100.0)
    extra = out[out["window_id"] == 0]["packets"].sum() - 100
    assert 0.8 * 200 <= extra <= 1.2 * 200


def test_stealth_scenario_adds_little_volume_but_many_nodes():
    # медіана фону тут велика, інакше 200 ботів по одному пакету самі собою дають обсяг
    # більший за 0.2× медіани: менше ніж один пакет на бота не буває
    cfg = config_for("S2", n_bots=200, victim=VICTIM)
    out = inject(background(), cfg, start_window=0, median_packets=100_000.0)
    w0 = out[out["window_id"] == 0]
    assert len(w0) == 201
    added = w0["packets"].sum() - 100
    assert added <= 0.2 * 100_000  # обсяг у межах сценарію S2
    assert added >= 200  # але кожен бот дає хоча б один пакет

def test_spoofed_scenario_gives_one_or_two_packets_per_bot():
    cfg = config_for("S4", n_bots=1000, victim=VICTIM)
    out = inject(background(), cfg, start_window=0, median_packets=100.0)
    injected = out[(out["window_id"] == 0) & (out["packets"] <= 2)]
    assert len(injected) == 1000
    assert injected["packets"].max() <= 2


def test_canonical_edge_order_is_preserved():
    cfg = config_for("S1", n_bots=10, victim=VICTIM)
    out = inject(background(), cfg, start_window=1, median_packets=100.0)
    assert (out["ip_a"] < out["ip_b"]).all()
    assert str(out["ip_a"].dtype) == "uint32" and str(out["packets"].dtype) == "int32"


def test_choose_start_windows_is_reproducible_and_fits_inside_the_day():
    windows = pd.DataFrame({"window_id": np.arange(100, dtype=np.int32)})
    first = choose_start_windows(windows, n_positions=20, duration=3, seed=0)
    assert first == choose_start_windows(windows, n_positions=20, duration=3, seed=0)
    assert len(first) == 20 and len(set(first)) == 20
    assert max(first) <= 97


def test_unknown_scenario_is_rejected():
    with pytest.raises(ValueError):
        config_for("S9", n_bots=10, victim=VICTIM)
    assert set(SCENARIO_DEFAULTS) == {"S1", "S2", "S3", "S4"}


def test_s3_demands_a_single_source():
    with pytest.raises(ValueError, match="одного джерела"):
        config_for("S3", n_bots=50, victim=VICTIM)
    assert config_for("S3", n_bots=1, victim=VICTIM).n_bots == 1


def test_packet_cap_of_a_scenario_actually_binds():
    # за медіани 10000 без обмеження вийшло б 5 пакетів на бота, але S4 дозволяє 2
    cfg = config_for("S4", n_bots=1000, victim=VICTIM)
    out = inject(background(), cfg, start_window=0, median_packets=10_000.0)
    injected = out[(out["window_id"] == 0) & (out["packets"] != 100)]
    assert len(injected) == 1000
    assert injected["packets"].unique().tolist() == [2]


def test_bots_never_collide_with_background_addresses():
    planned = bot_ips(20, seed=0, exclude=set())
    collider = int(planned[0])
    extra = pd.DataFrame(
        {
            "window_id": np.array([0], dtype=np.int32),
            "win_start_ts": np.array([1000.0]),
            "ip_a": np.array([min(collider, VICTIM)], dtype=np.uint32),
            "ip_b": np.array([max(collider, VICTIM)], dtype=np.uint32),
            "packets": np.array([1], dtype=np.int32),
            "bytes": np.array([60], dtype=np.int64),
        }
    )
    edges = pd.concat([background(), extra], ignore_index=True)
    cfg = config_for("S1", n_bots=20, victim=VICTIM)
    out = inject(edges, cfg, start_window=0, median_packets=100.0)
    injected = out[(out["window_id"] == 0) & (out["packets"] != 100) & (out["packets"] != 1)]
    bots = set(injected["ip_a"]) | set(injected["ip_b"])
    assert collider not in bots - {VICTIM}


def test_choose_start_windows_uses_the_last_usable_window():
    windows = pd.DataFrame({"window_id": np.arange(100, dtype=np.int32)})
    picked = choose_start_windows(windows, n_positions=98, duration=3, seed=0)
    assert max(picked) == 97 and len(picked) == 98
```

- [ ] **Крок 2: Запустити тест, переконатися, що падає**

```bash
.venv/bin/pytest tests/test_injection.py -q
```

Очікується: `ModuleNotFoundError: No module named 'specad.injection'`.

- [ ] **Крок 3: Реалізувати `src/specad/injection.py`**

```python
"""Синтетична інжекція DDoS на рівні агрегатів ребер вікна.

Інжекція працює не з пакетами, а з уже агрегованими ребрами: для моделі графа це
еквівалентно, але значно простіше й швидше. Сценарії S1–S4 описані в специфікації,
розділ 5.2. IP ботів беруться з 198.18.0.0/15 (benchmarking range за RFC 2544),
якого в реальному трафіку немає.
"""

from __future__ import annotations

from dataclasses import dataclass, replace

import numpy as np
import pandas as pd

from .ipaddr import ip_to_int

BOT_NET_START = ip_to_int("198.18.0.0")
BOT_NET_SIZE = 1 << 17

SCENARIO_DEFAULTS: dict[str, dict] = {
    "S1": {"volume_ratio": 1.0, "bytes_per_packet": 500, "max_packets_per_bot": 0},
    "S2": {"volume_ratio": 0.2, "bytes_per_packet": 500, "max_packets_per_bot": 5},
    "S3": {"volume_ratio": 2.0, "bytes_per_packet": 1500, "max_packets_per_bot": 0},
    "S4": {"volume_ratio": 0.5, "bytes_per_packet": 64, "max_packets_per_bot": 2},
}
"""Типові параметри сценаріїв; max_packets_per_bot = 0 означає «без обмеження»."""


@dataclass(frozen=True)
class InjectionConfig:
    """Конфігурація однієї інжекції."""

    scenario: str
    n_bots: int
    victim: int
    volume_ratio: float
    duration: int = 1
    bytes_per_packet: int = 500
    max_packets_per_bot: int = 0
    seed: int = 0


def config_for(scenario: str, n_bots: int, victim: int, **overrides) -> InjectionConfig:
    """Конфігурація сценарію з типовими параметрами, які можна перекрити."""
    if scenario not in SCENARIO_DEFAULTS:
        raise ValueError(f"невідомий сценарій: {scenario!r}, очікується один з {sorted(SCENARIO_DEFAULTS)}")
    if scenario == "S3" and n_bots != 1:
        raise ValueError(f"S3 — це сценарій одного джерела, отримано n_bots={n_bots}")
    base = InjectionConfig(scenario=scenario, n_bots=n_bots, victim=victim, **SCENARIO_DEFAULTS[scenario])
    return replace(base, **overrides) if overrides else base


def bot_ips(n_bots: int, seed: int, exclude: set[int]) -> np.ndarray:
    """n_bots різних IP з 198.18.0.0/15, жодного з exclude. Відтворювано за seed."""
    rng = np.random.default_rng(seed)
    chosen: list[int] = []
    seen: set[int] = set()
    while len(chosen) < n_bots:
        batch = BOT_NET_START + rng.integers(0, BOT_NET_SIZE, size=max(n_bots - len(chosen), 16))
        for ip in batch.tolist():
            if ip in seen or ip in exclude:
                continue
            seen.add(ip)
            chosen.append(ip)
            if len(chosen) == n_bots:
                break
    return np.array(chosen, dtype=np.uint32)


def choose_start_windows(
    windows: pd.DataFrame, n_positions: int, duration: int, seed: int
) -> list[int]:
    """n_positions різних початкових вікон так, щоб атака вміщалася в день."""
    ids = np.sort(windows["window_id"].to_numpy())
    usable = ids[: max(len(ids) - duration + 1, 1)]
    if n_positions > len(usable):
        raise ValueError(f"позицій {n_positions} більше, ніж доступних вікон {len(usable)}")
    rng = np.random.default_rng(seed)
    picked = rng.choice(usable, size=n_positions, replace=False)
    return sorted(int(x) for x in picked)


def _packets_per_bot(cfg: InjectionConfig, median_packets: float) -> int:
    total = max(cfg.n_bots, int(round(cfg.volume_ratio * median_packets)))
    per_bot = max(1, total // cfg.n_bots)
    if cfg.max_packets_per_bot:
        per_bot = min(per_bot, cfg.max_packets_per_bot)
    return per_bot


def inject(
    edges: pd.DataFrame, cfg: InjectionConfig, start_window: int, median_packets: float
) -> pd.DataFrame:
    """Копія edges із доданими ребрами бот→жертва у вікнах [start_window, +duration)."""
    exclude = set(edges["ip_a"].tolist()) | set(edges["ip_b"].tolist())
    bots = bot_ips(cfg.n_bots, cfg.seed, exclude)
    per_bot = _packets_per_bot(cfg, median_packets)
    victim = np.uint32(cfg.victim)

    ts_by_window = (
        edges.drop_duplicates("window_id").set_index("window_id")["win_start_ts"].to_dict()
    )
    frames = [edges]
    for offset in range(cfg.duration):
        wid = start_window + offset
        if wid not in ts_by_window:
            raise ValueError(f"вікна {wid} немає в агрегатах ребер")
        a = np.minimum(bots, victim)
        b = np.maximum(bots, victim)
        frames.append(
            pd.DataFrame(
                {
                    "window_id": np.full(cfg.n_bots, wid, dtype=np.int32),
                    "win_start_ts": np.full(cfg.n_bots, ts_by_window[wid], dtype=np.float64),
                    "ip_a": a.astype(np.uint32),
                    "ip_b": b.astype(np.uint32),
                    "packets": np.full(cfg.n_bots, per_bot, dtype=np.int32),
                    "bytes": np.full(cfg.n_bots, per_bot * cfg.bytes_per_packet, dtype=np.int64),
                }
            )
        )
    out = pd.concat(frames, ignore_index=True)
    return out.sort_values(["window_id", "ip_a", "ip_b"], ignore_index=True)
```

- [ ] **Крок 4: Запустити тест, переконатися, що проходить**

```bash
.venv/bin/pytest tests/test_injection.py -q
```

Очікується: `13 passed`.

- [ ] **Крок 5: Коміт**

```bash
git add src/specad/injection.py tests/test_injection.py
git commit -m "Додано синтетичну інжекцію DDoS (сценарії S1-S4)" -m "Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>"
```

---

### Задача 6: Розмітка вікон за атаками CIC-IDS2017

**Файли:**
- Створити: `src/specad/labels.py`
- Тест: `tests/test_labels.py`

**Інтерфейси:**
- Споживає: `ip_to_int` із задачі 2; контракти таблиць ребер і вікон.
- Віддає: `AttackInterval` (поля `name`, `start`, `end`, `victim`), `CICIDS2017: dict[str, tuple[AttackInterval, ...]]`, `label_windows(windows, intervals, dt, tz_offset_hours) -> np.ndarray`, `victim_packet_rate(edges, victim_ip) -> pd.Series`, `victims_of(intervals) -> tuple[int, ...]`.

> **Увага виконавцю:** інтервали й IP у `CICIDS2017` — це початкові значення з опису датасету. Перед використанням у розділі 4 роботи їх **обов'язково** звіряють із документацією завантаженого датасету і перевіряють емпірично через `victim_packet_rate` (задача 11, крок 3). Зсув часового поясу не вгадуємо: він вимірюється.

- [ ] **Крок 1: Написати тест, що падає**

`tests/test_labels.py`:

```python
"""Розмітка вікон за інтервалами атак і допоміжна перевірка зсуву часу."""
from datetime import datetime, timedelta, timezone

import numpy as np
import pandas as pd
import pytest

from specad.ipaddr import ip_to_int
from specad.labels import (
    CICIDS2017,
    AttackInterval,
    label_windows,
    victim_packet_rate,
    victims_of,
)

DT = 30.0
VICTIM = "192.168.10.50"


def ts_of(local: str, offset_hours: float) -> float:
    """Unix-час локального рядка 'YYYY-MM-DD HH:MM' при заданому зсуві."""
    return datetime.fromisoformat(local).replace(
        tzinfo=timezone(timedelta(hours=offset_hours))
    ).timestamp()


def windows_around(local_start: str, offset_hours: float, n: int = 10) -> pd.DataFrame:
    base = ts_of(local_start, offset_hours)
    return pd.DataFrame(
        {
            "window_id": np.arange(n, dtype=np.int32),
            "win_start_ts": base + DT * np.arange(n),
        }
    )


def test_windows_inside_the_interval_are_labelled():
    intervals = (AttackInterval("test", "2017-07-05 10:00", "2017-07-05 10:02", VICTIM),)
    windows = windows_around("2017-07-05 09:59", -3.0)  # 10 вікон по 30 с
    labels = label_windows(windows, intervals, dt=DT, tz_offset_hours=-3.0)
    # вікна 2..5 починаються з 10:00:00, 10:00:30, 10:01:00, 10:01:30
    assert labels.tolist() == [0, 0, 1, 1, 1, 1, 0, 0, 0, 0]
    assert labels.dtype == np.int8


def test_window_touching_the_interval_start_is_not_labelled():
    intervals = (AttackInterval("test", "2017-07-05 10:00", "2017-07-05 10:01", VICTIM),)
    windows = pd.DataFrame(
        {
            "window_id": np.array([0, 1], dtype=np.int32),
            "win_start_ts": [ts_of("2017-07-05 09:59:30", -3.0), ts_of("2017-07-05 10:00", -3.0)],
        }
    )
    labels = label_windows(windows, intervals, dt=DT, tz_offset_hours=-3.0)
    assert labels.tolist() == [0, 1]


def test_wrong_timezone_offset_shifts_the_labels_away():
    intervals = (AttackInterval("test", "2017-07-05 10:00", "2017-07-05 10:02", VICTIM),)
    windows = windows_around("2017-07-05 09:59", -3.0)
    assert label_windows(windows, intervals, dt=DT, tz_offset_hours=0.0).sum() == 0


def test_known_dataset_days_are_declared():
    assert set(CICIDS2017) == {"wednesday", "friday"}
    assert all(iv.victim == VICTIM for day in CICIDS2017.values() for iv in day)
    assert victims_of(CICIDS2017["friday"]) == (ip_to_int(VICTIM),)


def test_overlap_is_pinned_on_a_misaligned_grid_with_several_intervals():
    # реальні дані саме такі: кілька інтервалів, хвилинна точність і довільний початок сітки
    intervals = (
        AttackInterval("short", "2017-07-05 10:00:05", "2017-07-05 10:00:15", VICTIM),
        AttackInterval("second", "2017-07-05 10:01:40", "2017-07-05 10:02:20", VICTIM),
    )
    windows = pd.DataFrame(
        {
            "window_id": np.arange(6, dtype=np.int32),
            "win_start_ts": ts_of("2017-07-05 09:59:50", -3.0) + DT * np.arange(6),
        }
    )
    # вікна починаються о 09:59:50, 10:00:20, 10:00:50, 10:01:20, 10:01:50, 10:02:20
    labels = label_windows(windows, intervals, dt=DT, tz_offset_hours=-3.0)
    assert labels.tolist() == [1, 0, 0, 1, 1, 0]


def test_offset_sign_follows_the_iso_convention():
    # жорстка константа, а не дзеркало реалізації: 10:00 за UTC−3 — це 13:00 UTC
    intervals = (AttackInterval("t", "2017-07-05 10:00", "2017-07-05 10:01", VICTIM),)
    windows = pd.DataFrame(
        {"window_id": np.array([0], dtype=np.int32), "win_start_ts": [1499259600.0]}
    )
    assert label_windows(windows, intervals, dt=DT, tz_offset_hours=-3.0).tolist() == [1]
    assert label_windows(windows, intervals, dt=DT, tz_offset_hours=3.0).tolist() == [0]


def test_victim_packet_rate_counts_the_victim_on_either_side_of_the_edge():
    v = ip_to_int(VICTIM)
    lower = ip_to_int("10.0.0.9")  # тут жертва — ip_b
    higher = ip_to_int("205.174.165.73")  # а тут ip_a
    edges = pd.DataFrame(
        {
            "window_id": np.array([0, 0, 1], dtype=np.int32),
            "ip_a": np.array([min(v, lower), min(v, higher), 1], dtype=np.uint32),
            "ip_b": np.array([max(v, lower), max(v, higher), 2], dtype=np.uint32),
            "packets": np.array([10, 4, 99], dtype=np.int32),
        }
    )
    rate = victim_packet_rate(edges, VICTIM)
    assert rate.loc[0] == 14  # обидва боки ребра пораховані
    assert 1 not in rate.index  # вікно без жертви відсутнє, а не нульове


def test_victim_packet_rate_sums_packets_touching_the_victim():
    v = ip_to_int(VICTIM)
    other = ip_to_int("10.0.0.9")
    edges = pd.DataFrame(
        {
            "window_id": np.array([0, 0, 1], dtype=np.int32),
            "ip_a": np.array([min(v, other), 1, min(v, other)], dtype=np.uint32),
            "ip_b": np.array([max(v, other), 2, max(v, other)], dtype=np.uint32),
            "packets": np.array([10, 7, 3], dtype=np.int32),
        }
    )
    rate = victim_packet_rate(edges, VICTIM)
    assert rate.loc[0] == 10 and rate.loc[1] == 3
```

- [ ] **Крок 2: Запустити тест, переконатися, що падає**

```bash
.venv/bin/pytest tests/test_labels.py -q
```

Очікується: `ModuleNotFoundError: No module named 'specad.labels'`.

- [ ] **Крок 3: Реалізувати `src/specad/labels.py`**

```python
"""Інтервали атак CIC-IDS2017 і розмітка вікон.

Час в описі датасету локальний для місця захоплення, а у PCAP — unix-час, тому зсув
задається явно параметром tz_offset_hours. Його не вгадують, а вимірюють: це робить
scripts/check_timezone.py, а процедура прогону описана в задачі 13.

Угода про знак: tz_offset_hours — зсув локального часу відносно UTC, як в ISO 8601,
тобто local = UTC + offset. Для CIC-IDS2017 (Канада) він від'ємний.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

import numpy as np
import pandas as pd

from .ipaddr import ip_to_int


@dataclass(frozen=True)
class AttackInterval:
    """Інтервал атаки в локальному часі датасету."""

    name: str
    start: str
    end: str
    victim: str


CICIDS2017: dict[str, tuple[AttackInterval, ...]] = {
    "wednesday": (
        AttackInterval("Slowloris", "2017-07-05 09:47", "2017-07-05 10:10", "192.168.10.50"),
        AttackInterval("Slowhttptest", "2017-07-05 10:14", "2017-07-05 10:35", "192.168.10.50"),
        AttackInterval("Hulk", "2017-07-05 10:43", "2017-07-05 11:00", "192.168.10.50"),
        AttackInterval("GoldenEye", "2017-07-05 11:10", "2017-07-05 11:23", "192.168.10.50"),
    ),
    "friday": (
        AttackInterval("DDoS LOIC", "2017-07-07 15:56", "2017-07-07 16:16", "192.168.10.50"),
    ),
}
"""Початкові значення з опису датасету — підлягають звірці з документацією та перевірці."""


def _to_unix(local: str, tz_offset_hours: float) -> float:
    return (
        datetime.fromisoformat(local)
        .replace(tzinfo=timezone(timedelta(hours=tz_offset_hours)))
        .timestamp()
    )


def label_windows(
    windows: pd.DataFrame,
    intervals: tuple[AttackInterval, ...],
    dt: float,
    tz_offset_hours: float,
) -> np.ndarray:
    """1 для вікон, що перетинаються з будь-яким інтервалом атаки, інакше 0.

    Вікно [w, w+dt) вважається атакованим, якщо воно перетинається з [start, end):
    обидва кінці півінтервальні, тож вікно, яке лише торкається межі, не розмічається.
    tz_offset_hours — зсув за угодою ISO (local = UTC + offset). Результат позиційний:
    він відповідає порядку рядків переданої таблиці, а не значенням window_id.
    """
    labels = np.zeros(len(windows), dtype=np.int8)
    w_start = windows["win_start_ts"].to_numpy(dtype=np.float64)
    for iv in intervals:
        s = _to_unix(iv.start, tz_offset_hours)
        e = _to_unix(iv.end, tz_offset_hours)
        labels[(w_start < e) & (w_start + dt > s)] = 1
    return labels


def victims_of(intervals: tuple[AttackInterval, ...]) -> tuple[int, ...]:
    """Унікальні IP жертв (uint32) у порядку першої появи."""
    out: list[int] = []
    for iv in intervals:
        ip = ip_to_int(iv.victim)
        if ip not in out:
            out.append(ip)
    return tuple(out)


def victim_packet_rate(edges: pd.DataFrame, victim_ip: str) -> pd.Series:
    """Пакети за вікно на ребрах, один із кінців яких — жертва.

    Потрібно для перевірки зсуву часу: пік цього ряду має накладатися на
    задекларований інтервал атаки. Ряд індексований window_id і містить лише ті вікна,
    де жертва взагалі з'являлася: відсутній індекс — це не нуль. Споживач має зробити
    reindex за таблицею вікон із fill_value=0, щоб дістати повну часову вісь.
    """
    v = ip_to_int(victim_ip)
    mask = (edges["ip_a"] == v) | (edges["ip_b"] == v)
    return edges.loc[mask].groupby("window_id")["packets"].sum()
```

- [ ] **Крок 4: Запустити тест, переконатися, що проходить**

```bash
.venv/bin/pytest tests/test_labels.py -q
```

Очікується: `8 passed`.

- [ ] **Крок 5: Коміт**

```bash
git add src/specad/labels.py tests/test_labels.py
git commit -m "Додано розмітку вікон за інтервалами атак CIC-IDS2017" -m "Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>"
```

---

### Задача 7: Детектори без учителя та вибір порога

**Файли:**
- Створити: `src/specad/detectors.py`
- Тест: `tests/test_detectors.py`

**Інтерфейси:**
- Споживає: `FEATURE_NAMES` із задачі 2.
- Віддає: `SPECTRAL_COLUMNS`, `VOLUME_COLUMNS`, `ENTROPY_COLUMNS`, `ewma(x, alpha) -> np.ndarray`, `RobustZDetector(alpha=0.3)` з `.fit(X)/.score(X)`, `IForestDetector(n_estimators=200, random_state=0)` з `.fit(X)/.score(X)`, `choose_threshold(scores, fpr_target=0.01) -> float`, `alarms(scores, threshold) -> np.ndarray[bool]`, `time_split(n, train_frac=0.6, val_frac=0.2) -> tuple[slice, slice, slice]`.

- [ ] **Крок 1: Написати тест, що падає**

`tests/test_detectors.py`:

```python
"""Детектори без учителя: робастний z-score з EWMA та Isolation Forest."""
import numpy as np

from specad.detectors import (
    ENTROPY_COLUMNS,
    MAD_SCALE,
    SPECTRAL_COLUMNS,
    VOLUME_COLUMNS,
    IForestDetector,
    RobustZDetector,
    alarms,
    choose_threshold,
    ewma,
    time_split,
)


def normal_matrix(n: int = 400, seed: int = 0) -> np.ndarray:
    rng = np.random.default_rng(seed)
    return np.column_stack([rng.normal(10.0, 1.0, n), rng.normal(0.5, 0.05, n)])


def test_column_sets_match_the_specification():
    assert SPECTRAL_COLUMNS == ("lambda1_bin", "lambda1_w", "gap_bin", "ipr_v1", "lambda2_lsym")
    assert VOLUME_COLUMNS == ("packets", "bytes")
    assert ENTROPY_COLUMNS == ("entropy_src", "entropy_dst")


def test_ewma_smooths_a_single_spike():
    x = np.array([0.0, 0.0, 10.0, 0.0, 0.0])
    out = ewma(x, alpha=0.3)
    assert np.isclose(out[2], 3.0)
    assert np.isclose(out[3], 0.3 * 0.0 + 0.7 * 3.0)
    assert out[0] == 0.0


def test_robust_z_scores_are_small_on_normal_data_and_large_on_a_spike():
    X = normal_matrix()
    det = RobustZDetector().fit(X)
    assert np.median(det.score(X)) < 1.5
    spiked = X.copy()
    spiked[100, 0] = 60.0
    assert det.score(spiked)[100] > 10.0


def test_robust_z_survives_a_constant_feature():
    X = np.column_stack([np.ones(50), np.arange(50.0)])
    det = RobustZDetector().fit(X)
    scores = det.score(X)
    assert np.all(np.isfinite(scores))


def test_threshold_gives_the_requested_false_positive_rate():
    scores = np.linspace(0.0, 1.0, 1000)
    thr = choose_threshold(scores, fpr_target=0.01)
    assert 0.005 <= alarms(scores, thr).mean() <= 0.015


def test_iforest_ranks_an_outlier_above_normal_windows():
    X = normal_matrix()
    det = IForestDetector().fit(X)
    outlier = np.array([[60.0, 3.0]])
    assert det.score(outlier)[0] > np.quantile(det.score(X), 0.99)


def test_iforest_is_deterministic():
    X = normal_matrix()
    a = IForestDetector(random_state=0).fit(X).score(X)
    b = IForestDetector(random_state=0).fit(X).score(X)
    assert np.allclose(a, b)


def test_score_is_ewma_of_max_abs_z():
    # перевіряємо саму статистику: EWMA від максимуму |z| по ознаках, а не щось схоже
    X = np.array([[-1.0, 9.0], [0.0, 10.0], [1.0, 11.0], [0.0, 10.0], [4.0, 10.0]])
    det = RobustZDetector(alpha=0.5).fit(X)
    assert np.allclose(det.center_, [0.0, 10.0])
    assert np.isclose(det.scale_[0], MAD_SCALE)  # MAD = 1, масштаб = MAD * 1.4826
    z = np.abs(X - det.center_) / det.scale_
    raw = z.max(axis=1)
    expected, acc = [], raw[0]
    for value in raw:
        acc = 0.5 * value + 0.5 * acc
        expected.append(acc)
    assert np.allclose(det.score(X), expected)


def test_ewma_starts_from_the_first_value():
    out = ewma(np.array([5.0, 0.0, 0.0]), alpha=0.5)
    assert np.isclose(out[0], 5.0)  # s_0 = x_0, а не нуль
    assert np.isclose(out[1], 2.5)
    assert np.isclose(out[2], 1.25)


def test_downward_deviation_scores_as_well_as_upward():
    # для базового методу за ентропією аномалія — це падіння, а не зростання
    rng = np.random.default_rng(1)
    X = np.column_stack([rng.normal(5.0, 0.1, 300), rng.normal(5.0, 0.1, 300)])
    det = RobustZDetector().fit(X)
    dropped = X.copy()
    dropped[200, 1] = 0.5
    assert det.score(dropped)[200] > 10.0


def test_scale_stays_robust_when_training_data_is_contaminated():
    # зі std замість MAD викиди в навчальних даних роздули б масштаб і сховали атаку
    rng = np.random.default_rng(2)
    clean = rng.normal(10.0, 1.0, 400)
    dirty = clean.copy()
    dirty[:20] = 1000.0
    scale_clean = RobustZDetector().fit(np.column_stack([clean, clean])).scale_[0]
    scale_dirty = RobustZDetector().fit(np.column_stack([dirty, dirty])).scale_[0]
    assert abs(scale_dirty - scale_clean) < 0.2 * scale_clean


def test_iforest_is_invariant_to_feature_scale():
    # без стандартизації ознака з великим масштабом домінувала б над рештою
    rng = np.random.default_rng(3)
    base = np.column_stack([rng.normal(0.0, 1.0, 300), rng.normal(0.0, 1.0, 300)])
    factors = np.array([1.0, 1000.0])
    outlier = np.array([[4.0, 0.0]])
    plain = IForestDetector().fit(base).score(outlier)[0]
    scaled = IForestDetector().fit(base * factors).score(outlier * factors)[0]
    assert np.isclose(plain, scaled, rtol=0.05)


def test_time_split_is_60_20_20_and_ordered():
    train, val, test = time_split(100)
    assert (train.start, train.stop) == (0, 60)
    assert (val.start, val.stop) == (60, 80)
    assert (test.start, test.stop) == (80, 100)
```

- [ ] **Крок 2: Запустити тест, переконатися, що падає**

```bash
.venv/bin/pytest tests/test_detectors.py -q
```

Очікується: `ModuleNotFoundError: No module named 'specad.detectors'`.

- [ ] **Крок 3: Реалізувати `src/specad/detectors.py`**

```python
"""Детектори аномалій без учителя та вибір порога за цільовим FPR.

Базові неспектральні методи (B1 за обсягом, B2 за ентропіями) — це той самий
RobustZDetector, навчений на інших колонках: так порівняння чесне, бо процедура
порогування однакова для всіх.
"""

from __future__ import annotations

from dataclasses import dataclass, field

import numpy as np
from sklearn.ensemble import IsolationForest

from .features import FEATURE_NAMES

MAD_SCALE = 1.4826
"""Множник, що робить MAD незсуненою оцінкою σ для нормального розподілу."""

SPECTRAL_COLUMNS = FEATURE_NAMES
"""Спектральні ознаки; походять від FEATURE_NAMES, щоб набір не розійшовся з features.py."""
VOLUME_COLUMNS = ("packets", "bytes")
ENTROPY_COLUMNS = ("entropy_src", "entropy_dst")


def ewma(x: np.ndarray, alpha: float) -> np.ndarray:
    """Експоненційне згладжування: s_t = α·x_t + (1−α)·s_{t−1}, s_0 = x_0."""
    x = np.asarray(x, dtype=np.float64)
    out = np.empty_like(x)
    if x.size == 0:
        return out
    acc = float(x[0])
    for i, value in enumerate(x):
        acc = alpha * float(value) + (1.0 - alpha) * acc
        out[i] = acc
    return out


@dataclass
class RobustZDetector:
    """D1: score = EWMA(max_j |z_j|), z — робастний z-score ознаки."""

    alpha: float = 0.3
    center_: np.ndarray | None = field(default=None, init=False)
    scale_: np.ndarray | None = field(default=None, init=False)

    def fit(self, X: np.ndarray) -> "RobustZDetector":
        X = np.asarray(X, dtype=np.float64)
        self.center_ = np.median(X, axis=0)
        mad = np.median(np.abs(X - self.center_), axis=0) * MAD_SCALE
        self.scale_ = np.where(mad > 0, mad, 1.0)
        return self

    def score(self, X: np.ndarray) -> np.ndarray:
        if self.center_ is None:
            raise RuntimeError("детектор не навчений: спершу викличте fit")
        z = np.abs((np.asarray(X, dtype=np.float64) - self.center_) / self.scale_)
        return ewma(z.max(axis=1), self.alpha)


@dataclass
class IForestDetector:
    """D2: Isolation Forest на стандартизованих ознаках; score = −score_samples."""

    n_estimators: int = 200
    random_state: int = 0
    model_: IsolationForest | None = field(default=None, init=False)
    center_: np.ndarray | None = field(default=None, init=False)
    scale_: np.ndarray | None = field(default=None, init=False)

    def fit(self, X: np.ndarray) -> "IForestDetector":
        X = np.asarray(X, dtype=np.float64)
        self.center_ = X.mean(axis=0)
        std = X.std(axis=0)
        self.scale_ = np.where(std > 0, std, 1.0)
        self.model_ = IsolationForest(
            n_estimators=self.n_estimators, random_state=self.random_state
        ).fit((X - self.center_) / self.scale_)
        return self

    def score(self, X: np.ndarray) -> np.ndarray:
        if self.model_ is None:
            raise RuntimeError("детектор не навчений: спершу викличте fit")
        Xs = (np.asarray(X, dtype=np.float64) - self.center_) / self.scale_
        return -self.model_.score_samples(Xs)


def choose_threshold(scores: np.ndarray, fpr_target: float = 0.01) -> float:
    """Поріг як квантиль (1 − fpr_target) оцінок на нормальних валідаційних вікнах."""
    return float(np.quantile(np.asarray(scores, dtype=np.float64), 1.0 - fpr_target))


def alarms(scores: np.ndarray, threshold: float) -> np.ndarray:
    """Булева маска тривог."""
    return np.asarray(scores, dtype=np.float64) > threshold


def time_split(
    n: int, train_frac: float = 0.6, val_frac: float = 0.2
) -> tuple[slice, slice, slice]:
    """Розбиття за часом на навчання / валідацію (поріг) / тест без перемішування."""
    n_train = int(n * train_frac)
    n_val = int(n * val_frac)
    return slice(0, n_train), slice(n_train, n_train + n_val), slice(n_train + n_val, n)
```

- [ ] **Крок 4: Запустити тест, переконатися, що проходить**

```bash
.venv/bin/pytest tests/test_detectors.py -q
```

Очікується: `13 passed`.

- [ ] **Крок 5: Коміт**

```bash
git add src/specad/detectors.py tests/test_detectors.py
git commit -m "Додано детектори без учителя та вибір порога за FPR" -m "Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>"
```

---

### Задача 8: Метрики якості виявлення

**Файли:**
- Створити: `src/specad/evaluate.py`
- Тест: `tests/test_evaluate.py`

**Інтерфейси:**
- Споживає: нічого з попередніх задач.
- Віддає: `episodes(y_true) -> list[tuple[int, int]]`, `window_metrics(y_true, y_pred, scores) -> dict`, `detection_delay(y_true, y_pred) -> dict`, `localization_accuracy(victim_true, top1, top3, mask) -> dict`.

- [ ] **Крок 1: Написати тест, що падає**

`tests/test_evaluate.py`:

```python
"""Метрики рівня вікон, затримка виявлення та точність локалізації."""
import numpy as np

from specad.evaluate import detection_delay, episodes, localization_accuracy, window_metrics


def test_episodes_finds_contiguous_attack_runs():
    y = np.array([0, 1, 1, 0, 0, 1, 0, 1, 1, 1])
    assert episodes(y) == [(1, 2), (5, 5), (7, 9)]
    assert episodes(np.zeros(5, dtype=int)) == []


def test_window_metrics_on_a_handmade_case():
    # fp != fn і precision != recall: інакше переставлені місцями формули дали б
    # ті самі числа й тест нічого не зафіксував би
    y_true = np.array([0, 0, 1, 1, 1, 0, 0, 0])
    y_pred = np.array([0, 1, 1, 0, 0, 0, 0, 0])
    scores = np.array([0.1, 0.8, 0.9, 0.4, 0.35, 0.2, 0.05, 0.15])
    m = window_metrics(y_true, y_pred, scores)
    assert m["tp"] == 1 and m["fp"] == 1 and m["fn"] == 2 and m["tn"] == 4
    assert np.isclose(m["precision"], 0.5)  # 1 / (1 + 1)
    assert np.isclose(m["recall"], 1 / 3)  # 1 / (1 + 2)
    assert np.isclose(m["f1"], 0.4)  # гармонічне: 2PR/(P+R); середнє дало б 0.41667
    assert np.isclose(m["fpr"], 0.2)  # fp / (fp + tn), а не fp / усі вікна
    # жорсткі значення, бо інакше AUC можна було б порахувати по тривогах замість оцінок
    assert np.isclose(m["roc_auc"], 13 / 15)
    assert np.isclose(m["pr_auc"], 29 / 36)


def test_window_metrics_without_positives_returns_nan_aucs():
    y_true = np.zeros(5, dtype=int)
    m = window_metrics(y_true, np.zeros(5, dtype=int), np.linspace(0, 1, 5))
    assert np.isnan(m["roc_auc"]) and np.isnan(m["pr_auc"])
    assert m["precision"] == 0.0 and m["recall"] == 0.0


def test_detection_delay_counts_windows_from_episode_start():
    # чотири епізоди: затримки 0, 1, 3 (останнє вікно епізоду) і один пропущений,
    # попри тривогу одразу після нього. Різні затримки фіксують саме середнє:
    # сума дала б 4, максимум 3, медіана 1
    y_true = np.array([1, 1, 1, 0, 1, 1, 1, 0, 1, 1, 1, 1, 0, 1, 0])
    y_pred = np.array([1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 0, 1])
    d = detection_delay(y_true, y_pred)
    assert d["total_episodes"] == 4
    assert d["detected_episodes"] == 3
    assert np.isclose(d["mean_delay_windows"], 4 / 3)


def test_detection_delay_when_nothing_is_detected():
    d = detection_delay(np.array([0, 1, 1]), np.zeros(3, dtype=int))
    assert d["detected_episodes"] == 0 and np.isnan(d["mean_delay_windows"])


def test_localization_accuracy_uses_only_masked_windows():
    # у третьому рядку top1 відрізняється від top3[0] (інакше top1 можна було б брати
    # з top3), у другому жертва стоїть саме на третьому місці (інакше top3 можна було б
    # обрізати до двох), а останній рядок відкинутий маскою, хоч і був би влученням
    victim_true = np.array([7, 7, 7, 7, 7], dtype=np.uint32)
    top1 = np.array([7, 9, 5, 9, 7], dtype=np.uint32)
    top3 = [[7, 1, 2], [1, 2, 7], [1, 2, 3], [9, 1, 2], [7, 0, 0]]
    mask = np.array([True, True, True, True, False])
    acc = localization_accuracy(victim_true, top1, top3, mask)
    assert acc["n_windows"] == 4
    assert np.isclose(acc["top1_accuracy"], 0.25)
    assert np.isclose(acc["top3_accuracy"], 0.5)


def test_localization_accuracy_with_empty_mask():
    acc = localization_accuracy(
        np.array([7], dtype=np.uint32), np.array([7], dtype=np.uint32), [[7]], np.array([False])
    )
    assert acc["n_windows"] == 0 and np.isnan(acc["top1_accuracy"])
```

- [ ] **Крок 2: Запустити тест, переконатися, що падає**

```bash
.venv/bin/pytest tests/test_evaluate.py -q
```

Очікується: `ModuleNotFoundError: No module named 'specad.evaluate'`.

- [ ] **Крок 3: Реалізувати `src/specad/evaluate.py`**

```python
"""Метрики виявлення на рівні вікон.

Затримка вважається всередині епізоду: якщо тривога не пролунала до кінця епізоду,
епізод вважається пропущеним і в середню затримку не входить (кількість пропущених
видно з detected_episodes проти total_episodes).
"""

from __future__ import annotations

from typing import Sequence

import numpy as np
from sklearn.metrics import average_precision_score, roc_auc_score


def episodes(y_true: np.ndarray) -> list[tuple[int, int]]:
    """Межі [start, end] суміжних ділянок, де y_true == 1."""
    idx = np.flatnonzero(np.asarray(y_true))
    if idx.size == 0:
        return []
    breaks = np.flatnonzero(np.diff(idx) > 1)
    starts = np.concatenate([idx[:1], idx[breaks + 1]])
    ends = np.concatenate([idx[breaks], idx[-1:]])
    return [(int(s), int(e)) for s, e in zip(starts, ends)]


def window_metrics(y_true: np.ndarray, y_pred: np.ndarray, scores: np.ndarray) -> dict:
    """precision, recall, f1, fpr, ROC-AUC, PR-AUC і таблиця помилок на рівні вікон."""
    y_true = np.asarray(y_true).astype(int)
    y_pred = np.asarray(y_pred).astype(int)
    tp = int(np.sum((y_pred == 1) & (y_true == 1)))
    fp = int(np.sum((y_pred == 1) & (y_true == 0)))
    fn = int(np.sum((y_pred == 0) & (y_true == 1)))
    tn = int(np.sum((y_pred == 0) & (y_true == 0)))
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    both_classes = y_true.min() != y_true.max()
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "fpr": fpr,
        "roc_auc": float(roc_auc_score(y_true, scores)) if both_classes else float("nan"),
        "pr_auc": float(average_precision_score(y_true, scores)) if both_classes else float("nan"),
    }


def detection_delay(y_true: np.ndarray, y_pred: np.ndarray) -> dict:
    """Середня затримка виявлення у вікнах по епізодах атак."""
    y_pred = np.asarray(y_pred).astype(int)
    eps = episodes(y_true)
    delays: list[int] = []
    for start, end in eps:
        hit = np.flatnonzero(y_pred[start : end + 1] == 1)
        if hit.size:
            delays.append(int(hit[0]))
    return {
        "total_episodes": len(eps),
        "detected_episodes": len(delays),
        "mean_delay_windows": float(np.mean(delays)) if delays else float("nan"),
    }


def localization_accuracy(
    victim_true: np.ndarray,
    top1: np.ndarray,
    top3: Sequence[Sequence[int]],
    mask: np.ndarray,
) -> dict:
    """Частка вікон (серед відібраних маскою), де жертва в top-1 і в top-3."""
    mask = np.asarray(mask, dtype=bool)
    idx = np.flatnonzero(mask)
    if idx.size == 0:
        return {"n_windows": 0, "top1_accuracy": float("nan"), "top3_accuracy": float("nan")}
    victim_true = np.asarray(victim_true)
    top1 = np.asarray(top1)
    hits1 = sum(int(top1[i]) == int(victim_true[i]) for i in idx)
    hits3 = sum(int(victim_true[i]) in [int(x) for x in top3[i]] for i in idx)
    return {
        "n_windows": int(idx.size),
        "top1_accuracy": hits1 / idx.size,
        "top3_accuracy": hits3 / idx.size,
    }
```

- [ ] **Крок 4: Запустити тест, переконатися, що проходить**

```bash
.venv/bin/pytest tests/test_evaluate.py -q
```

Очікується: `7 passed`.

- [ ] **Крок 5: Коміт**

```bash
git add src/specad/evaluate.py tests/test_evaluate.py
git commit -m "Додано метрики виявлення, затримку та точність локалізації" -m "Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>"
```

---

### Задача 9: Етап 2 — таблиця ознак вікон

**Файли:**
- Створити: `src/specad/pipeline.py`
- Створити: `scripts/compute_features.py`
- Тест: `tests/test_pipeline.py`

**Інтерфейси:**
- Споживає: `window_features` (задача 2), `InjectionConfig`/`config_for`/`inject`/`choose_start_windows` (задача 5), `label_windows`/`CICIDS2017` (задача 6).
- Віддає: `median_window_packets(windows) -> float`, `inject_many(edges, windows, cfg, positions) -> tuple[pd.DataFrame, np.ndarray]`, `compute_feature_table(edges, windows, weight="log", labels=None, meta=None) -> pd.DataFrame`, CLI `scripts/compute_features.py`.

- [ ] **Крок 1: Написати тест, що падає**

`tests/test_pipeline.py`:

```python
"""Етап 2: агрегати ребер (+ інжекція) → таблиця ознак вікон."""
import subprocess
import sys
from pathlib import Path

import numpy as np
import pandas as pd

from specad.features import FEATURE_NAMES
from specad.injection import config_for
from specad.ipaddr import ip_to_int
from specad.pipeline import compute_feature_table, inject_many, median_window_packets

VICTIM = ip_to_int("192.168.10.50")


def background(n_windows: int = 12) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Фон: у кожному вікні три ребра по 100 пакетів між чотирма адресами."""
    pairs = [("10.0.0.1", "10.0.0.2"), ("10.0.0.1", "192.168.10.50"), ("10.0.0.2", "10.0.0.3")]
    rows = []
    for wid in range(n_windows):
        for a, b in pairs:
            ia, ib = sorted((ip_to_int(a), ip_to_int(b)))
            rows.append((wid, 1000.0 + 30.0 * wid, ia, ib, 100, 60000))
    edges = pd.DataFrame(rows, columns=["window_id", "win_start_ts", "ip_a", "ip_b", "packets", "bytes"]).astype(
        {"window_id": "int32", "ip_a": "uint32", "ip_b": "uint32", "packets": "int32", "bytes": "int64"}
    )
    windows = pd.DataFrame(
        {
            "window_id": np.arange(n_windows, dtype=np.int32),
            "win_start_ts": 1000.0 + 30.0 * np.arange(n_windows),
            "packets": np.full(n_windows, 300, dtype=np.int64),
            "bytes": np.full(n_windows, 180000, dtype=np.int64),
            "n_nodes": np.full(n_windows, 4, dtype=np.int32),
            "n_edges": np.full(n_windows, 3, dtype=np.int32),
            "entropy_src": np.full(n_windows, 1.5),
            "entropy_dst": np.full(n_windows, 1.2),  # відрізняється від src навмисне
            "late_packets": np.zeros(n_windows, dtype=np.int32),
        }
    )
    return edges, windows


def test_median_window_packets_ignores_empty_windows():
    _, windows = background(5)
    windows["packets"] = [0, 100, 200, 300, 1000]
    # медіана непорожніх — 250: із нулем вийшло б 200, із середнім 400, із максимумом 1000
    assert median_window_packets(windows) == 250.0


def test_feature_table_has_one_row_per_window_with_all_columns():
    edges, windows = background()
    table = compute_feature_table(edges, windows, weight="log")
    assert len(table) == len(windows)
    for name in (*FEATURE_NAMES, "window_id", "win_start_ts", "packets", "entropy_src", "label", "weight"):
        assert name in table.columns
    assert table["label"].tolist() == [0] * len(windows)


def test_injection_raises_lambda1_in_injected_windows_only():
    edges, windows = background()
    cfg = config_for("S1", n_bots=300, victim=VICTIM)
    injected_edges, labels = inject_many(edges, windows, cfg, positions=[4])
    table = compute_feature_table(injected_edges, windows, labels=labels)
    assert labels.tolist() == [0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0]
    attacked = table.loc[table["label"] == 1, "lambda1_bin"].to_numpy()
    clean = table.loc[table["label"] == 0, "lambda1_bin"].to_numpy()
    assert attacked.size == 1
    assert attacked[0] > 5 * clean.max()
    assert table.loc[table["label"] == 1, "victim_top1"].iloc[0] == VICTIM


def test_injection_into_several_positions_uses_different_botnets():
    edges, windows = background()
    cfg = config_for("S1", n_bots=20, victim=VICTIM)
    injected_edges, labels = inject_many(edges, windows, cfg, positions=[2, 7])
    assert labels.sum() == 2
    bots_first = set(injected_edges[injected_edges["window_id"] == 2]["ip_a"]) | set(
        injected_edges[injected_edges["window_id"] == 2]["ip_b"]
    )
    bots_second = set(injected_edges[injected_edges["window_id"] == 7]["ip_a"]) | set(
        injected_edges[injected_edges["window_id"] == 7]["ip_b"]
    )
    assert bots_first != bots_second


def test_empty_window_produces_zero_features():
    edges, windows = background(3)
    edges = edges[edges["window_id"] != 1]
    table = compute_feature_table(edges, windows)
    assert table.loc[1, "lambda1_bin"] == 0.0 and table.loc[1, "n_nodes"] == 0
    assert table.loc[1, "n_edges"] == 0  # з підсумку вікна тут було б 3


def test_weight_scheme_reaches_the_weighted_feature():
    # на цьому тримається абляція E3: якби weight ігнорувався, вона порівнювала б
    # три однакові набори ознак
    edges, windows = background()
    log_table = compute_feature_table(edges, windows, weight="log")
    raw_table = compute_feature_table(edges, windows, weight="raw")
    assert log_table["weight"].iloc[0] == "log" and raw_table["weight"].iloc[0] == "raw"
    assert raw_table["lambda1_w"].iloc[0] > 10 * log_table["lambda1_w"].iloc[0]
    assert np.isclose(log_table["lambda1_bin"].iloc[0], raw_table["lambda1_bin"].iloc[0])


def test_longer_attack_labels_every_affected_window():
    edges, windows = background()
    cfg = config_for("S1", n_bots=50, victim=VICTIM, duration=3)
    _, labels = inject_many(edges, windows, cfg, positions=[2])
    assert labels.tolist() == [0, 0, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0]


def test_feature_table_dtypes_match_the_contract():
    edges, windows = background(3)
    table = compute_feature_table(edges, windows, labels=np.zeros(3, dtype=np.int8))
    assert str(table["window_id"].dtype) == "int32"
    assert str(table["victim_top1"].dtype) == "uint32"
    assert str(table["label"].dtype) == "int8"
    assert str(table["n_nodes"].dtype) == "int32" and str(table["n_edges"].dtype) == "int32"


def test_cli_writes_feature_parquet(tmp_path):
    edges, windows = background()
    edges_path = tmp_path / "edges.parquet"
    windows_path = tmp_path / "windows.parquet"
    out_path = tmp_path / "features.parquet"
    edges.to_parquet(edges_path, index=False)
    windows.to_parquet(windows_path, index=False)
    cmd = [
        sys.executable, str(Path("scripts/compute_features.py")),
        "--edges", str(edges_path),
        "--windows", str(windows_path),
        "--out", str(out_path),
        "--weight", "log",
        "--inject", "S1",
        "--n-bots", "200",
        "--victim", "192.168.10.50",
        "--positions", "3",
        "--seed", "0",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    table = pd.read_parquet(out_path)
    assert len(table) == len(windows)
    assert table["label"].sum() == 3
    assert table["scenario"].iloc[0] == "S1" and table["n_bots"].iloc[0] == 200
    assert table.loc[table["label"] == 1, "lambda1_bin"].min() > table.loc[table["label"] == 0, "lambda1_bin"].max()
```

- [ ] **Крок 2: Запустити тест, переконатися, що падає**

```bash
.venv/bin/pytest tests/test_pipeline.py -q
```

Очікується: `ModuleNotFoundError: No module named 'specad.pipeline'`.

- [ ] **Крок 3: Реалізувати `src/specad/pipeline.py`**

```python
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
) -> tuple[pd.DataFrame, np.ndarray]:
    """Інжекція в кілька початкових вікон.

    Кожна позиція отримує свій seed (cfg.seed + номер позиції), тому ботнети в різних
    атаках різні, але все лишається відтворюваним.
    """
    median_packets = median_window_packets(windows)
    out = edges
    labels = np.zeros(len(windows), dtype=np.int8)
    id_to_row = {int(w): i for i, w in enumerate(windows["window_id"].tolist())}
    for i, start in enumerate(positions):
        out = inject(out, replace(cfg, seed=cfg.seed + i), int(start), median_packets)
        for offset in range(cfg.duration):
            row = id_to_row.get(int(start) + offset)
            if row is not None:
                labels[row] = 1
    return out, labels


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
```

- [ ] **Крок 4: Реалізувати `scripts/compute_features.py`**

```python
#!/usr/bin/env python3
"""Етап 2: агрегати ребер (+ інжекція, + розмітка) → таблиця ознак вікон.

Приклади:
    # чистий нормальний день
    .venv/bin/python scripts/compute_features.py \
        --edges data/edges/monday_w30.parquet --windows data/windows/monday_w30.parquet \
        --out results/features/monday_clean.parquet

    # день з реальними атаками
    .venv/bin/python scripts/compute_features.py \
        --edges data/edges/friday_w30.parquet --windows data/windows/friday_w30.parquet \
        --out results/features/friday_real.parquet --day friday --tz-offset -3 --dt 30

    # нормальний день із синтетичним DDoS
    .venv/bin/python scripts/compute_features.py \
        --edges data/edges/monday_w30.parquet --windows data/windows/monday_w30.parquet \
        --out results/features/monday_S1_500.parquet \
        --inject S1 --n-bots 500 --victim 192.168.10.50 --positions 20
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from specad.injection import choose_start_windows, config_for  # noqa: E402
from specad.ipaddr import ip_to_int  # noqa: E402
from specad.labels import CICIDS2017, label_windows  # noqa: E402
from specad.pipeline import compute_feature_table, inject_many  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser(description="агрегати ребер → ознаки вікон")
    ap.add_argument("--edges", required=True)
    ap.add_argument("--windows", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--weight", default="log", choices=["bin", "log", "raw"])
    ap.add_argument("--day", default="", help="monday / wednesday / friday; для реальної розмітки")
    ap.add_argument("--tz-offset", type=float, default=-3.0, help="зсув локального часу датасету")
    ap.add_argument("--dt", type=float, default=30.0)
    ap.add_argument("--inject", default="", choices=["", "S1", "S2", "S3", "S4"])
    ap.add_argument("--n-bots", type=int, default=0)
    ap.add_argument("--volume-ratio", type=float, default=0.0, help="0 — типове значення сценарію")
    ap.add_argument("--duration", type=int, default=1)
    ap.add_argument("--positions", type=int, default=20, help="скільки вікон атакувати")
    ap.add_argument("--victim", default="192.168.10.50")
    ap.add_argument("--seed", type=int, default=0)
    args = ap.parse_args()

    edges = pd.read_parquet(args.edges)
    windows = pd.read_parquet(args.windows)
    labels = None
    meta = {"scenario": "", "n_bots": 0, "volume_ratio": 0.0}

    if args.inject:
        overrides = {"duration": args.duration, "seed": args.seed}
        if args.volume_ratio:
            overrides["volume_ratio"] = args.volume_ratio
        cfg = config_for(args.inject, n_bots=args.n_bots, victim=ip_to_int(args.victim), **overrides)
        positions = choose_start_windows(windows, args.positions, cfg.duration, args.seed)
        edges, labels = inject_many(edges, windows, cfg, positions)
        meta = {"scenario": cfg.scenario, "n_bots": cfg.n_bots, "volume_ratio": cfg.volume_ratio}
    elif args.day in CICIDS2017:
        labels = label_windows(windows, CICIDS2017[args.day], args.dt, args.tz_offset)
        meta = {"scenario": f"real:{args.day}", "n_bots": 0, "volume_ratio": 0.0}

    table = compute_feature_table(edges, windows, weight=args.weight, labels=labels, meta=meta)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    table.to_parquet(out, index=False)
    print(f"готово: {len(table)} вікон, атакованих {int(table['label'].sum())} → {out}")


if __name__ == "__main__":
    main()
```

- [ ] **Крок 5: Запустити тест, переконатися, що проходить**

```bash
.venv/bin/pytest tests/test_pipeline.py -q
```

Очікується: `10 passed`.

- [ ] **Крок 6: Коміт**

```bash
git add src/specad/pipeline.py scripts/compute_features.py tests/test_pipeline.py
git commit -m "Додано етап 2: таблиця ознак вікон і CLI" -m "Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>"
```

---

### Задача 10: Експерименти як функції

**Файли:**
- Створити: `src/specad/experiments.py`
- Тест: `tests/test_experiments.py`

**Інтерфейси:**
- Споживає: детектори й пороги (задача 7), метрики (задача 8), `compute_feature_table`/`inject_many` (задача 9), `config_for`/`choose_start_windows` (задача 5).
- Віддає: `DetectorSpec(name, columns, kind)`, `DETECTOR_SPECS`, `build_detector(spec)`, `calibrate(normal_features, spec, fpr_target=0.01)`, `evaluate_on(features, spec, detector, threshold) -> dict`, `detectability_threshold(normal_lambda1, victim_degree, k=3.0) -> float`, `sensitivity_table(...) -> pd.DataFrame`, `leave_one_out_specs(spec) -> list[DetectorSpec]`, `cost_table(edges, weight="log") -> pd.DataFrame`.

- [ ] **Крок 1: Написати тест, що падає**

`tests/test_experiments.py`:

```python
"""Експериментальні функції: калібрування, оцінювання, чутливість, вартість."""
import numpy as np
import pandas as pd

from specad.detectors import MAD_SCALE, SPECTRAL_COLUMNS, VOLUME_COLUMNS, time_split
from specad.pipeline import compute_feature_table
from specad.experiments import (
    DETECTOR_SPECS,
    DetectorSpec,
    calibrate,
    cost_table,
    detectability_threshold,
    evaluate_on,
    leave_one_out_specs,
    sensitivity_table,
)
from specad.ipaddr import ip_to_int
from tests.test_pipeline import background

VICTIM = ip_to_int("192.168.10.50")


def normal_features(n: int = 200, seed: int = 0) -> pd.DataFrame:
    rng = np.random.default_rng(seed)
    return pd.DataFrame(
        {
            "window_id": np.arange(n),
            "lambda1_bin": rng.normal(3.0, 0.2, n),
            "lambda1_w": rng.normal(6.0, 0.3, n),
            "gap_bin": rng.normal(1.0, 0.1, n),
            "ipr_v1": rng.normal(0.3, 0.02, n),
            "lambda2_lsym": rng.normal(0.8, 0.05, n),
            "packets": rng.normal(1000.0, 50.0, n),
            "bytes": rng.normal(600000.0, 30000.0, n),
            "entropy_src": rng.normal(5.0, 0.2, n),
            "entropy_dst": rng.normal(5.0, 0.2, n),
            "label": np.zeros(n, dtype=np.int8),
        }
    )


def test_detector_specs_cover_d1_d2_b1_b2():
    names = [s.name for s in DETECTOR_SPECS]
    assert names == ["D1", "D2", "B1", "B2"]
    assert dict((s.name, s.columns) for s in DETECTOR_SPECS)["D1"] == SPECTRAL_COLUMNS
    assert dict((s.name, s.columns) for s in DETECTOR_SPECS)["B1"] == VOLUME_COLUMNS


def test_calibrated_detector_keeps_fpr_near_target_on_clean_data():
    features = normal_features(600)
    spec = DETECTOR_SPECS[0]
    det, thr = calibrate(features, spec, fpr_target=0.01)
    # на відкладеній частині, якої не бачили ні навчання, ні вибір порога
    _, _, test = time_split(len(features))
    held_out = features.iloc[test].reset_index(drop=True)
    metrics = evaluate_on(held_out, spec, det, thr)
    assert metrics["fpr"] <= 0.05
    assert metrics["detector"] == "D1"
    assert metrics["total_episodes"] == 0


def test_evaluate_on_detects_an_obvious_spike():
    features = normal_features(400)
    spec = DETECTOR_SPECS[0]
    det, thr = calibrate(features, spec)
    attacked = features.copy()
    attacked.loc[350:352, "lambda1_bin"] = 40.0
    attacked.loc[350:352, "label"] = 1
    metrics = evaluate_on(attacked, spec, det, thr)
    assert metrics["recall"] >= 2 / 3
    assert metrics["detected_episodes"] == 1


def test_detectability_threshold_matches_the_formula():
    constant = np.full(100, 5.0)
    # σ̂ = 0 → N* = 5² − d_v
    assert np.isclose(detectability_threshold(constant, victim_degree=0.0), 25.0)
    assert np.isclose(detectability_threshold(constant, victim_degree=10.0), 15.0)
    assert detectability_threshold(constant, victim_degree=100.0) == 0.0
    # розсіяний фон: медіана 5, MAD 1, тож σ̂ = MAD_SCALE і N* = (5 + 3·MAD_SCALE)²
    spread = np.array([3.0, 4.0, 5.0, 6.0, 7.0])
    expected = (5.0 + 3.0 * MAD_SCALE) ** 2
    assert np.isclose(detectability_threshold(spread, victim_degree=0.0), expected)
    assert not np.isclose(expected, 64.0)  # без масштабування MAD вийшло б (5 + 3)²


def test_leave_one_out_specs_drop_exactly_one_feature_each():
    spec = DetectorSpec("D1", SPECTRAL_COLUMNS, "robust_z")
    subsets = leave_one_out_specs(spec)
    assert len(subsets) == len(SPECTRAL_COLUMNS)
    assert all(len(s.columns) == len(SPECTRAL_COLUMNS) - 1 for s in subsets)
    assert {s.name for s in subsets} == {f"D1-{c}" for c in SPECTRAL_COLUMNS}


def test_sensitivity_table_has_a_row_per_scenario_bots_and_detector():
    edges, windows = background(40)
    table = sensitivity_table(
        edges,
        windows,
        scenarios=("S1", "S2"),
        n_bots_grid=(10, 100),
        victim=VICTIM,
        n_positions=3,
        weight="log",
        seeds=(0,),  # цей тест перевіряє форму таблиці, а не повтори за seed-ами
    )
    assert len(table) == 2 * 2 * len(DETECTOR_SPECS)
    assert set(table.columns) >= {"scenario", "n_bots", "detector", "recall", "fpr", "n_star"}
    strong = table[(table["scenario"] == "S1") & (table["n_bots"] == 100) & (table["detector"] == "D1")]
    assert strong["recall"].iloc[0] == 1.0


def test_s3_is_swept_as_a_single_source_scenario():
    # S3 за визначенням має одне джерело, тож сітка кількості ботів до нього не застосовується
    edges, windows = background(40)
    table = sensitivity_table(
        edges,
        windows,
        scenarios=("S3",),
        n_bots_grid=(10, 500),
        victim=VICTIM,
        n_positions=3,
        weight="log",
        seeds=(0,),
    )
    assert table["n_bots"].unique().tolist() == [1]
    assert len(table) == len(DETECTOR_SPECS)


def test_cost_table_measures_per_window_time():
    edges, _ = background(5)
    table = cost_table(edges, weight="log")
    assert len(table) == 5
    assert set(table.columns) == {"window_id", "n_nodes", "n_edges", "seconds"}
    assert (table["seconds"] > 0).all()
```

- [ ] **Крок 2: Запустити тест, переконатися, що падає**

```bash
.venv/bin/pytest tests/test_experiments.py -q
```

Очікується: `ModuleNotFoundError: No module named 'specad.experiments'`.

- [ ] **Крок 3: Реалізувати `src/specad/experiments.py`**

```python
"""Експерименти E1–E4 як функції над таблицями ознак.

Калібрування завжди відбувається на нормальних вікнах: детектор навчається на
train-частині, поріг береться з val-частини (див. detectors.time_split). Оцінювання —
на окремій таблиці ознак (з інжекцією або з реальними атаками).
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Sequence

import numpy as np
import pandas as pd

from .detectors import (
    ENTROPY_COLUMNS,
    MAD_SCALE,
    SPECTRAL_COLUMNS,
    VOLUME_COLUMNS,
    IForestDetector,
    RobustZDetector,
    alarms,
    choose_threshold,
    time_split,
)
from .evaluate import detection_delay, window_metrics
from .features import window_features
from .injection import config_for
from .pipeline import compute_feature_table, inject_many


@dataclass(frozen=True)
class DetectorSpec:
    """Детектор = набір колонок + вид моделі."""

    name: str
    columns: tuple[str, ...]
    kind: str  # "robust_z" | "iforest"


DETECTOR_SPECS = (
    DetectorSpec("D1", SPECTRAL_COLUMNS, "robust_z"),
    DetectorSpec("D2", SPECTRAL_COLUMNS, "iforest"),
    DetectorSpec("B1", VOLUME_COLUMNS, "robust_z"),
    DetectorSpec("B2", ENTROPY_COLUMNS, "robust_z"),
)


def build_detector(spec: DetectorSpec):
    """Нова ненавчена модель за описом."""
    if spec.kind == "robust_z":
        return RobustZDetector()
    if spec.kind == "iforest":
        return IForestDetector()
    raise ValueError(f"невідомий вид детектора: {spec.kind!r}")


def calibrate(normal_features: pd.DataFrame, spec: DetectorSpec, fpr_target: float = 0.01):
    """Навчання на train-частині нормального дня і поріг на val-частині.

    Оцінки рахуються на всьому ряду, і лише потім береться валідаційний зріз: EWMA
    у RobustZDetector причинне, тож оцінювання самого зрізу перезапустило б згладжування
    з його першого вікна і дало б поріг, не порівнянний з оцінками на повному ряді.
    """
    X = normal_features[list(spec.columns)].to_numpy(dtype=np.float64)
    train, val, _ = time_split(len(X))
    det = build_detector(spec).fit(X[train])
    return det, choose_threshold(det.score(X)[val], fpr_target)


def evaluate_on(features: pd.DataFrame, spec: DetectorSpec, detector, threshold: float) -> dict:
    """Метрики детектора на таблиці ознак із колонкою label."""
    X = features[list(spec.columns)].to_numpy(dtype=np.float64)
    scores = detector.score(X)
    y_pred = alarms(scores, threshold).astype(int)
    y_true = features["label"].to_numpy().astype(int)
    out = window_metrics(y_true, y_pred, scores)
    out.update(detection_delay(y_true, y_pred))
    out["detector"] = spec.name
    out["threshold"] = float(threshold)
    return out


def detectability_threshold(
    normal_lambda1: np.ndarray, victim_degree: float, k: float = 3.0
) -> float:
    """N* з умови Т4: найменша кількість джерел, за якої sqrt(d_v + N) > μ̂ + k·σ̂."""
    x = np.asarray(normal_lambda1, dtype=np.float64)
    center = float(np.median(x))
    sigma = float(np.median(np.abs(x - center)) * MAD_SCALE)
    return max((center + k * sigma) ** 2 - victim_degree, 0.0)


def leave_one_out_specs(spec: DetectorSpec) -> list[DetectorSpec]:
    """Копії детектора, у кожній з яких вилучено одну ознаку (абляція E3)."""
    return [
        DetectorSpec(f"{spec.name}-{dropped}", tuple(c for c in spec.columns if c != dropped), spec.kind)
        for dropped in spec.columns
    ]


def sensitivity_table(
    edges: pd.DataFrame,
    windows: pd.DataFrame,
    scenarios: Sequence[str],
    n_bots_grid: Sequence[int],
    victim: int,
    n_positions: int = 20,
    weight: str = "log",
    fpr_target: float = 0.01,
    seed: int = 0,
    specs: Sequence[DetectorSpec] = DETECTOR_SPECS,
) -> pd.DataFrame:
    """E1: recall залежно від сценарію, кількості ботів і детектора.

    Калібрування — на чистих ознаках того ж дня, оцінювання — на ознаках з інжекцією.
    """
    from .injection import choose_start_windows

    clean = compute_feature_table(edges, windows, weight=weight)
    calibrated = {spec.name: (spec, *calibrate(clean, spec, fpr_target)) for spec in specs}
    victim_degree = float(
        ((edges["ip_a"] == victim) | (edges["ip_b"] == victim)).groupby(edges["window_id"]).sum().median()
    )
    n_star = detectability_threshold(clean["lambda1_bin"].to_numpy(), victim_degree)

    rows: list[dict] = []
    for scenario in scenarios:
        # S3 — сценарій одного джерела, тож сітка кількості ботів до нього не застосовується
        grid = (1,) if scenario == "S3" else tuple(int(x) for x in n_bots_grid)
        for n_bots in grid:
            cfg = config_for(scenario, n_bots=int(n_bots), victim=victim, seed=seed)
            positions = choose_start_windows(windows, n_positions, cfg.duration, seed)
            injected_edges, labels = inject_many(edges, windows, cfg, positions)
            features = compute_feature_table(injected_edges, windows, weight=weight, labels=labels)
            for name, (spec, det, thr) in calibrated.items():
                metrics = evaluate_on(features, spec, det, thr)
                rows.append(
                    {
                        "scenario": scenario,
                        "n_bots": int(n_bots),
                        "victim_degree": victim_degree,
                        "n_star": n_star,
                        **metrics,
                    }
                )
    return pd.DataFrame(rows)


def cost_table(edges: pd.DataFrame, weight: str = "log") -> pd.DataFrame:
    """E4: час обчислення ознак одного вікна залежно від його розміру."""
    rows: list[dict] = []
    for wid, group in edges.groupby("window_id"):
        started = time.perf_counter()
        feats = window_features(group, weight=weight)
        rows.append(
            {
                "window_id": int(wid),
                "n_nodes": feats["n_nodes"],
                "n_edges": feats["n_edges"],
                "seconds": time.perf_counter() - started,
            }
        )
    return pd.DataFrame(rows)
```

- [ ] **Крок 4: Запустити тест, переконатися, що проходить**

```bash
.venv/bin/pytest tests/test_experiments.py -q
```

Очікується: `8 passed`. Якщо `test_sensitivity_table...` падає на recall < 1.0 — не «підкручувати» тест: перевірити, що інжекція дійсно піднімає `lambda1_bin` (див. `test_injection_raises_lambda1_in_injected_windows_only`), бо це той самий механізм.

- [ ] **Крок 5: Коміт**

```bash
git add src/specad/experiments.py tests/test_experiments.py
git commit -m "Додано експериментальні функції E1 та E4" -m "Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>"
```

---

### Задача 11: CLI етапу 3 — прогін E1–E4 і рисунки

**Файли:**
- Створити: `scripts/run_experiments.py`
- Тест: `tests/test_run_experiments_cli.py`

**Інтерфейси:**
- Споживає: усе з задач 7–10.
- Віддає: CLI `scripts/run_experiments.py --experiment E1|E2|E3|E4 ...`, файли `results/metrics/<experiment>.csv` і `results/figures/<experiment>.pdf`.

- [ ] **Крок 1: Написати тест, що падає**

`tests/test_run_experiments_cli.py`:

```python
"""Прогін E1 та E4 через CLI на синтетичному фоні."""
import subprocess
import sys
from pathlib import Path

import pandas as pd

from tests.test_pipeline import background


def prepare(tmp_path):
    edges, windows = background(40)
    edges_path = tmp_path / "edges.parquet"
    windows_path = tmp_path / "windows.parquet"
    edges.to_parquet(edges_path, index=False)
    windows.to_parquet(windows_path, index=False)
    return edges_path, windows_path


def test_e1_writes_metrics_and_figure(tmp_path):
    edges_path, windows_path = prepare(tmp_path)
    cmd = [
        sys.executable, str(Path("scripts/run_experiments.py")),
        "--experiment", "E1",
        "--edges", str(edges_path),
        "--windows", str(windows_path),
        "--victim", "192.168.10.50",
        "--scenarios", "S1,S2",
        "--n-bots-grid", "10,100",
        "--positions", "3",
        "--dt-label", "30",
        "--metrics-dir", str(tmp_path / "metrics"),
        "--figures-dir", str(tmp_path / "figures"),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    table = pd.read_csv(tmp_path / "metrics" / "E1.csv")
    assert {"scenario", "n_bots", "detector", "recall", "n_star", "dt_label"} <= set(table.columns)
    assert len(table) == 2 * 2 * 4 * 2  # два seed-и у команді вище
    assert table["dt_label"].unique().tolist() == [30]
    assert (tmp_path / "figures" / "E1.pdf").exists()


def test_e2_writes_metrics_for_every_detector(tmp_path):
    # E2 і E3 дають головні числа роботи, тож їх шлях теж має бути під тестом
    from specad.injection import config_for
    from specad.ipaddr import ip_to_int
    from specad.pipeline import compute_feature_table, inject_many

    edges, windows = background(40)
    victim = ip_to_int("192.168.10.50")
    clean = compute_feature_table(edges, windows)
    cfg = config_for("S1", n_bots=200, victim=victim)
    attacked_edges, labels = inject_many(edges, windows, cfg, positions=[30])
    attacked = compute_feature_table(attacked_edges, windows, labels=labels)
    clean_path = tmp_path / "clean.parquet"
    attacked_path = tmp_path / "attacked.parquet"
    clean.to_parquet(clean_path, index=False)
    attacked.to_parquet(attacked_path, index=False)

    cmd = [
        sys.executable, str(Path("scripts/run_experiments.py")),
        "--experiment", "E2",
        "--normal-features", str(clean_path),
        "--features", str(attacked_path),
        "--metrics-dir", str(tmp_path / "metrics"),
        "--figures-dir", str(tmp_path / "figures"),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    table = pd.read_csv(tmp_path / "metrics" / "E2.csv")
    assert table["detector"].tolist() == ["D1", "D2", "B1", "B2"]
    assert {"precision", "recall", "f1", "fpr", "mean_delay_windows"} <= set(table.columns)
    assert (tmp_path / "figures" / "E2.pdf").exists()


def test_e3_covers_weight_ablations_and_leave_one_out(tmp_path):
    edges_path, windows_path = prepare(tmp_path)
    cmd = [
        sys.executable, str(Path("scripts/run_experiments.py")),
        "--experiment", "E3",
        "--edges", str(edges_path),
        "--windows", str(windows_path),
        "--victim", "192.168.10.50",
        "--scenarios", "S1",
        "--n-bots-grid", "10,100",
        "--positions", "3",
        "--dt-label", "30",
        "--metrics-dir", str(tmp_path / "metrics"),
        "--figures-dir", str(tmp_path / "figures"),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    table = pd.read_csv(tmp_path / "metrics" / "E3.csv")
    assert set(table["ablation"]) == {"weight=bin", "weight=log", "weight=raw", "leave-one-out"}
    assert table["dt_label"].unique().tolist() == [30]
    assert (tmp_path / "figures" / "E3.pdf").exists()


def test_e4_writes_cost_table_and_figure(tmp_path):
    edges_path, windows_path = prepare(tmp_path)
    cmd = [
        sys.executable, str(Path("scripts/run_experiments.py")),
        "--experiment", "E4",
        "--edges", str(edges_path),
        "--windows", str(windows_path),
        "--metrics-dir", str(tmp_path / "metrics"),
        "--figures-dir", str(tmp_path / "figures"),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    table = pd.read_csv(tmp_path / "metrics" / "E4.csv")
    assert len(table) == 40 and table["seconds"].min() > 0
    assert (tmp_path / "figures" / "E4.pdf").exists()
```

- [ ] **Крок 2: Запустити тест, переконатися, що падає**

```bash
.venv/bin/pytest tests/test_run_experiments_cli.py -q
```

Очікується: помилка `can't open file 'scripts/run_experiments.py'` і `returncode != 0`.

- [ ] **Крок 3: Реалізувати `scripts/run_experiments.py`**

```python
#!/usr/bin/env python3
"""Етап 3: прогін експериментів E1–E4, метрики в CSV і рисунки в PDF.

Приклади:
    # E1: чутливість на синтетиці
    .venv/bin/python scripts/run_experiments.py --experiment E1 \
        --edges data/edges/monday_w30.parquet --windows data/windows/monday_w30.parquet \
        --victim 192.168.10.50

    # E2: реальні атаки, калібрування на понеділку
    .venv/bin/python scripts/run_experiments.py --experiment E2 \
        --normal-features results/features/monday_clean.parquet \
        --features results/features/friday_real.parquet

    # E3: абляції; E4: вартість
    .venv/bin/python scripts/run_experiments.py --experiment E3 \
        --edges data/edges/monday_w30.parquet --windows data/windows/monday_w30.parquet \
        --victim 192.168.10.50
"""

from __future__ import annotations

import argparse
import sys
from functools import partial
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import pandas as pd  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from specad.experiments import (  # noqa: E402
    DETECTOR_SPECS,
    calibrate,
    cost_table,
    evaluate_on,
    leave_one_out_specs,
    sensitivity_table,
)
from specad.ipaddr import ip_to_int  # noqa: E402


def plot_e1(table: pd.DataFrame, path: Path) -> None:
    scenarios = sorted(table["scenario"].unique())
    fig, axes = plt.subplots(1, len(scenarios), figsize=(5 * len(scenarios), 4), squeeze=False)
    for ax, scenario in zip(axes[0], scenarios):
        part = table[table["scenario"] == scenario]
        for detector in sorted(part["detector"].unique()):
            sub = part[part["detector"] == detector].sort_values("n_bots")
            ax.plot(sub["n_bots"], sub["recall"], marker="o", label=detector)
        n_star = float(part["n_star"].iloc[0])
        ax.axvline(n_star, color="gray", linestyle="--", label=f"N* ≈ {n_star:.0f}")
        ax.set_xscale("log")
        ax.set_xlabel("кількість джерел N")
        ax.set_ylabel("recall")
        ax.set_title(f"сценарій {scenario}")
        ax.set_ylim(-0.05, 1.05)
        ax.legend(fontsize=8)
    fig.tight_layout()
    fig.savefig(path)
    plt.close(fig)


def plot_bars(table: pd.DataFrame, path: Path, *, column: str, title: str) -> None:
    fig, ax = plt.subplots(figsize=(6, 4))
    ax.bar(table["detector"], table[column])
    ax.set_ylabel(column)
    ax.set_title(title)
    fig.tight_layout()
    fig.savefig(path)
    plt.close(fig)


def plot_e3(table: pd.DataFrame, path: Path) -> None:
    """Абляції: recall залежно від кількості джерел, окрема лінія на кожну абляцію.

    Усереднювати recall по всіх сценаріях і всіх N в одну смужку немає сенсу: це змішує
    умови, у яких метод свідомо поводиться по-різному. Для абляцій ваг показуємо основний
    детектор D1, а для leave-one-out — усі його урізані варіанти.
    """
    shown = table[(table["detector"] == "D1") | (table["ablation"] == "leave-one-out")]
    fig, ax = plt.subplots(figsize=(7, 4.5))
    for (ablation, detector), part in shown.groupby(["ablation", "detector"]):
        curve = part.groupby("n_bots", as_index=False)["recall"].mean()
        label = detector if ablation == "leave-one-out" else ablation
        ax.plot(curve["n_bots"], curve["recall"], marker="o", label=label)
    ax.set_xscale("log")
    ax.set_xlabel("кількість джерел N")
    ax.set_ylabel("recall (середній по сценаріях)")
    ax.set_ylim(-0.05, 1.05)
    ax.set_title("E3: абляції")
    ax.legend(fontsize=8)
    fig.tight_layout()
    fig.savefig(path)
    plt.close(fig)


def plot_e4(table: pd.DataFrame, path: Path) -> None:
    fig, ax = plt.subplots(figsize=(5, 4))
    ax.scatter(table["n_nodes"], table["seconds"] * 1000.0, s=12)
    ax.set_xlabel("вершин у вікні")
    ax.set_ylabel("мс на вікно")
    ax.set_title("вартість обчислення ознак")
    fig.tight_layout()
    fig.savefig(path)
    plt.close(fig)


def main() -> None:
    ap = argparse.ArgumentParser(description="прогін експериментів E1–E4")
    ap.add_argument("--experiment", required=True, choices=["E1", "E2", "E3", "E4"])
    ap.add_argument("--edges", default="")
    ap.add_argument("--windows", default="")
    ap.add_argument("--features", default="", help="ознаки дня з атаками (E2)")
    ap.add_argument("--normal-features", default="", help="чисті ознаки для калібрування (E2)")
    ap.add_argument("--victim", default="192.168.10.50")
    ap.add_argument("--scenarios", default="S1,S2,S3,S4,S5")
    ap.add_argument("--n-bots-grid", default="1,10,50,100,500,2000")
    ap.add_argument("--positions", type=int, default=20)
    ap.add_argument("--weight", default="log", choices=["bin", "log", "raw"])
    ap.add_argument("--fpr-target", type=float, default=0.01)
    ap.add_argument(
        "--dt-label",
        default="",
        help="позначка довжини вікна у вихідних таблицях (10, 30, 60): абляція за Δt "
        "робиться окремими прогонами над ребрами відповідної довжини",
    )
    ap.add_argument("--metrics-dir", default="results/metrics")
    ap.add_argument("--figures-dir", default="results/figures")
    args = ap.parse_args()

    metrics_dir = Path(args.metrics_dir)
    figures_dir = Path(args.figures_dir)
    metrics_dir.mkdir(parents=True, exist_ok=True)
    figures_dir.mkdir(parents=True, exist_ok=True)
    csv_path = metrics_dir / f"{args.experiment}.csv"
    pdf_path = figures_dir / f"{args.experiment}.pdf"

    if args.experiment in {"E1", "E3", "E4"}:
        if not args.edges or not args.windows:
            raise SystemExit("для цього експерименту потрібні --edges і --windows")
        edges = pd.read_parquet(args.edges)
        windows = pd.read_parquet(args.windows)

    if args.experiment == "E1":
        table = sensitivity_table(
            edges,
            windows,
            scenarios=tuple(args.scenarios.split(",")),
            n_bots_grid=tuple(int(x) for x in args.n_bots_grid.split(",")),
            victim=ip_to_int(args.victim),
            n_positions=args.positions,
            weight=args.weight,
            fpr_target=args.fpr_target,
        )
        draw = plot_e1

    elif args.experiment == "E2":
        if not args.features or not args.normal_features:
            raise SystemExit("для E2 потрібні --features і --normal-features")
        normal = pd.read_parquet(args.normal_features)
        attacked = pd.read_parquet(args.features)
        rows = []
        for spec in DETECTOR_SPECS:
            det, thr = calibrate(normal, spec, args.fpr_target)
            rows.append(evaluate_on(attacked, spec, det, thr))
        table = pd.DataFrame(rows)
        draw = partial(plot_bars, column="f1", title="E2: реальні атаки CIC-IDS2017")

    elif args.experiment == "E3":
        victim = ip_to_int(args.victim)
        parts = []
        for weight in ("bin", "log", "raw"):
            part = sensitivity_table(
                edges,
                windows,
                scenarios=tuple(args.scenarios.split(",")),
                n_bots_grid=tuple(int(x) for x in args.n_bots_grid.split(",")),
                victim=victim,
                n_positions=args.positions,
                weight=weight,
                fpr_target=args.fpr_target,
            )
            part["ablation"] = f"weight={weight}"
            parts.append(part)
        loo = sensitivity_table(
            edges,
            windows,
            scenarios=tuple(args.scenarios.split(",")),
            n_bots_grid=tuple(int(x) for x in args.n_bots_grid.split(",")),
            victim=victim,
            n_positions=args.positions,
            weight=args.weight,
            fpr_target=args.fpr_target,
            specs=tuple(leave_one_out_specs(DETECTOR_SPECS[0])),
        )
        loo["ablation"] = "leave-one-out"
        parts.append(loo)
        table = pd.concat(parts, ignore_index=True)
        draw = plot_e3

    else:  # E4
        table = cost_table(edges, weight=args.weight)
        draw = plot_e4

    table["dt_label"] = args.dt_label
    table.to_csv(csv_path, index=False)
    draw(table, pdf_path)
    print(f"готово: {csv_path}, {pdf_path}")


if __name__ == "__main__":
    main()
```

- [ ] **Крок 4: Запустити тест, переконатися, що проходить**

```bash
.venv/bin/pytest tests/test_run_experiments_cli.py -q
```

Очікується: `4 passed`.

- [ ] **Крок 5: Запустити весь набір тестів**

```bash
.venv/bin/pytest -q
```

Очікується: усі тести проходять (близько 60).

- [ ] **Крок 6: Коміт**

```bash
git add scripts/run_experiments.py tests/test_run_experiments_cli.py
git commit -m "Додано CLI етапу 3: експерименти E1-E4 і рисунки" -m "Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>"
```

---

### Задача 12: Вимірювання зсуву часового поясу

**Файли:**
- Змінити: `src/specad/labels.py` (додати `estimate_tz_offset`)
- Створити: `scripts/check_timezone.py`
- Тест: `tests/test_labels.py` (додати тести)

**Інтерфейси:**
- Споживає: `victim_packet_rate`, `label_windows` із задачі 6.
- Віддає: `estimate_tz_offset(edges, windows, intervals, dt, candidates=None) -> tuple[float, pd.DataFrame]`, CLI `scripts/check_timezone.py`.

Навіщо: інтервали атак у документації датасету подані в локальному часі, і зсув відносно unix-часу PCAP не можна вгадати. Міра якості зсуву — у скільки разів середня інтенсивність трафіку до жертви у «атакованих» вікнах перевищує середню в решті вікон. Правильний зсув дає різке максимальне відношення.

- [ ] **Крок 1: Написати тест, що падає**

Додати в кінець `tests/test_labels.py`:

```python
def test_estimate_tz_offset_recovers_a_known_shift():
    from specad.labels import estimate_tz_offset

    true_offset = -3.0
    intervals = (AttackInterval("test", "2017-07-05 10:00", "2017-07-05 10:05", VICTIM),)
    n = 40
    base = ts_of("2017-07-05 09:50", true_offset)
    windows = pd.DataFrame(
        {
            "window_id": np.arange(n, dtype=np.int32),
            "win_start_ts": base + DT * np.arange(n),
            "packets": np.full(n, 100, dtype=np.int64),
        }
    )
    attacked = (windows["win_start_ts"] >= ts_of("2017-07-05 10:00", true_offset)) & (
        windows["win_start_ts"] < ts_of("2017-07-05 10:05", true_offset)
    )
    v = ip_to_int(VICTIM)
    other = ip_to_int("10.0.0.9")
    edges = pd.DataFrame(
        {
            "window_id": windows["window_id"].to_numpy(),
            "ip_a": np.full(n, min(v, other), dtype=np.uint32),
            "ip_b": np.full(n, max(v, other), dtype=np.uint32),
            "packets": np.where(attacked, 10000, 10).astype(np.int32),
        }
    )
    best, scan = estimate_tz_offset(edges, windows, intervals, dt=DT)
    assert np.isclose(best, true_offset)
    assert set(scan.columns) == {"tz_offset_hours", "ratio", "labelled_windows"}
    assert scan["ratio"].max() > 10.0


def test_estimate_tz_offset_refuses_when_the_victim_is_absent():
    # саме цей випадок перевірка й має ловити: IP жертви в константах не той, що в
    # завантаженому датасеті. Без неї функція повертала б −12 годин, і це виглядало б
    # як правдоподібна відповідь
    from specad.labels import estimate_tz_offset

    intervals = (AttackInterval("test", "2017-07-05 10:00", "2017-07-05 10:05", VICTIM),)
    windows = pd.DataFrame(
        {
            "window_id": np.arange(4, dtype=np.int32),
            "win_start_ts": ts_of("2017-07-05 09:50", -3.0) + DT * np.arange(4),
            "packets": np.full(4, 10, dtype=np.int64),
        }
    )
    other = ip_to_int("10.0.0.1")
    edges = pd.DataFrame(
        {
            "window_id": np.zeros(1, dtype=np.int32),
            "ip_a": np.array([other], dtype=np.uint32),
            "ip_b": np.array([other + 1], dtype=np.uint32),
            "packets": np.array([5], dtype=np.int32),
        }
    )
    with pytest.raises(ValueError, match="жертви"):
        estimate_tz_offset(edges, windows, intervals, dt=DT)
```

- [ ] **Крок 2: Запустити тест, переконатися, що падає**

```bash
.venv/bin/pytest tests/test_labels.py -q
```

Очікується: `ImportError: cannot import name 'estimate_tz_offset'`.

- [ ] **Крок 3: Додати функцію в `src/specad/labels.py`**

Дописати в кінець файлу:

```python
def estimate_tz_offset(
    edges: pd.DataFrame,
    windows: pd.DataFrame,
    intervals: tuple[AttackInterval, ...],
    dt: float,
    candidates: np.ndarray | None = None,
) -> tuple[float, pd.DataFrame]:
    """Зсув, за якого інтервали атак найкраще накладаються на пік трафіку до жертви.

    Для кожного зсуву-кандидата рахується відношення середньої інтенсивності трафіку до
    жертви у розмічених вікнах до середньої в усіх інших. Повертає (найкращий зсув,
    таблиця сканування) — таблицю варто показати в роботі як обґрунтування вибору.
    """
    if candidates is None:
        candidates = np.arange(-12.0, 12.5, 0.5)
    victim_ip = intervals[0].victim
    rate = victim_packet_rate(edges, victim_ip)
    series = (
        windows[["window_id"]]
        .assign(rate=windows["window_id"].map(rate).fillna(0.0).to_numpy(dtype=np.float64))["rate"]
        .to_numpy()
    )
    rows: list[dict] = []
    for offset in candidates:
        labels = label_windows(windows, intervals, dt, float(offset)).astype(bool)
        inside = series[labels]
        outside = series[~labels]
        ratio = (
            float(inside.mean() / outside.mean())
            if inside.size and outside.size and outside.mean() > 0
            else 0.0
        )
        rows.append(
            {
                "tz_offset_hours": float(offset),
                "ratio": ratio,
                "labelled_windows": int(labels.sum()),
            }
        )
    scan = pd.DataFrame(rows)
    if scan["ratio"].max() <= 0.0:
        # без цієї перевірки функція повернула б −12 годин (перший кандидат) і виглядала б
        # як правдоподібна відповідь, хоча насправді міряти нічого
        raise ValueError(
            f"ні за якого зсуву немає трафіку до жертви {victim_ip} у розмічених вікнах, "
            "тож зсув виміряти неможливо: або IP жертви в CICIDS2017 не відповідає "
            "завантаженому датасету, або захоплення не покриває інтервал атаки"
        )
    best = float(scan.loc[scan["ratio"].idxmax(), "tz_offset_hours"])
    return best, scan
```

- [ ] **Крок 4: Реалізувати `scripts/check_timezone.py`**

```python
#!/usr/bin/env python3
"""Перевірка зсуву часового поясу для розмітки CIC-IDS2017.

Приклад:
    .venv/bin/python scripts/check_timezone.py --day friday \
        --edges data/edges/friday_w30.parquet --windows data/windows/friday_w30.parquet
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import pandas as pd  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from specad.labels import CICIDS2017, estimate_tz_offset, victim_packet_rate  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser(description="вимірювання зсуву часу для розмітки")
    ap.add_argument("--day", required=True, choices=sorted(CICIDS2017))
    ap.add_argument("--edges", required=True)
    ap.add_argument("--windows", required=True)
    ap.add_argument("--dt", type=float, default=30.0)
    ap.add_argument("--figures-dir", default="results/figures")
    args = ap.parse_args()

    edges = pd.read_parquet(args.edges)
    windows = pd.read_parquet(args.windows)
    intervals = CICIDS2017[args.day]
    best, scan = estimate_tz_offset(edges, windows, intervals, args.dt)

    print(scan.sort_values("ratio", ascending=False).head(5).to_string(index=False))
    print(f"\nнайкращий зсув: {best:+.1f} год")
    print("використовуйте його як --tz-offset у scripts/compute_features.py")

    # reindex за таблицею вікон: victim_packet_rate пропускає вікна без жертви,
    # і без цього на графіку вони з'єдналися б лінією замість нулів
    rate = victim_packet_rate(edges, intervals[0].victim).reindex(
        windows["window_id"], fill_value=0
    )
    fig, axes = plt.subplots(2, 1, figsize=(8, 6))
    axes[0].plot(rate.index, rate.to_numpy())
    axes[0].set_title(f"пакети до жертви {intervals[0].victim} ({args.day})")
    axes[0].set_xlabel("вікно")
    axes[1].plot(scan["tz_offset_hours"], scan["ratio"], marker="o", ms=3)
    axes[1].axvline(best, color="red", linestyle="--", label=f"{best:+.1f} год")
    axes[1].set_xlabel("зсув, годин")
    axes[1].set_ylabel("відношення інтенсивностей")
    axes[1].legend()
    fig.tight_layout()
    out = Path(args.figures_dir)
    out.mkdir(parents=True, exist_ok=True)
    fig.savefig(out / f"tz_check_{args.day}.pdf")
    print(f"рисунок: {out / f'tz_check_{args.day}.pdf'}")


if __name__ == "__main__":
    main()
```

- [ ] **Крок 5: Запустити тести, переконатися, що проходять**

```bash
.venv/bin/pytest tests/test_labels.py -q
```

Очікується: `10 passed`.

- [ ] **Крок 6: Коміт**

```bash
git add src/specad/labels.py scripts/check_timezone.py tests/test_labels.py
git commit -m "Додано вимірювання зсуву часового поясу датасету" -m "Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>"
```

---

### Задача 13: Прогін на реальних даних

Це не код, а процедура. Виконується після того, як PCAP CIC-IDS2017 завантажені в `data/raw/`. Кожен крок має очікуваний результат; якщо результат інший — спершу розбираємося з причиною, і тільки потім ідемо далі.

**Файли:**
- Створити: `docs/runs/2026-xx-xx-real-data.md` (журнал прогону: команди, час виконання, числа, висновки)

- [ ] **Крок 1: Перевірити місце на диску**

```bash
df -h . | tail -1
```

Очікується: вільно ≥ 35 ГБ. Якщо менше — звільнити місце або обробляти по одному дню з видаленням PCAP після кроку 2.

- [ ] **Крок 2: Швидкий прогін на 200 тисячах пакетів понеділка**

```bash
.venv/bin/python scripts/extract_edges.py --pcap data/raw/Monday-WorkingHours.pcap \
    --day monday_sample --dt 30 --max-packets 200000
```

Очікується: повідомлення «готово: N вікон…», `late_packets` — одиниці або нулі. Якщо запізнілих пакетів багато (більше 1 % від усіх) — зафіксувати це в журналі прогону, бо це означає немонотонність захоплення.

- [ ] **Крок 3: Наскрізна перевірка на зразку**

```bash
.venv/bin/python scripts/compute_features.py \
    --edges data/edges/monday_sample_w30.parquet \
    --windows data/windows/monday_sample_w30.parquet \
    --out results/features/sample_S1_500.parquet \
    --inject S1 --n-bots 500 --victim 192.168.10.50 --positions 5
```

Очікується: `label` = 1 у п'яти вікнах, і в них `lambda1_bin` помітно вищий. Перевірка:

```bash
.venv/bin/python - <<'EOF'
import pandas as pd
t = pd.read_parquet("results/features/sample_S1_500.parquet")
print(t.groupby("label")[["lambda1_bin", "packets"]].describe().T)
print("жертва в top-1:", (t[t.label == 1].victim_top1 == 3232238130).mean())
EOF
```

Очікується: максимум `lambda1_bin` серед чистих вікон менший за мінімум серед атакованих; жертва в top-1 у всіх атакованих вікнах.

- [ ] **Крок 4: Повна обробка трьох днів**

```bash
for day in Monday Wednesday Friday; do
  .venv/bin/python scripts/extract_edges.py --pcap "data/raw/${day}-WorkingHours.pcap" \
      --day "$(echo "$day" | tr 'A-Z' 'a-z')" --dt 30
done
```

Очікується: по одному файлу в `data/edges/` і `data/windows/` на день. Орієнтовний час — десятки хвилин на день; записати фактичний у журнал.

- [ ] **Крок 5: Виміряти зсув часу і розмітити дні з атаками**

```bash
.venv/bin/python scripts/check_timezone.py --day wednesday \
    --edges data/edges/wednesday_w30.parquet --windows data/windows/wednesday_w30.parquet
.venv/bin/python scripts/check_timezone.py --day friday \
    --edges data/edges/friday_w30.parquet --windows data/windows/friday_w30.parquet
```

Очікується: обидва дні дають однаковий найкращий зсув із відношенням інтенсивностей помітно більшим за 1 (орієнтовно ≥ 3). Якщо зсуви різні або відношення близьке до 1 — інтервали в `labels.CICIDS2017` не відповідають завантаженому датасету: звірити з його документацією і виправити константи, потім повторити.

- [ ] **Крок 6: Порахувати ознаки для трьох днів**

```bash
OFFSET=<зсув із кроку 5>
.venv/bin/python scripts/compute_features.py --edges data/edges/monday_w30.parquet \
    --windows data/windows/monday_w30.parquet --out results/features/monday_clean.parquet
for day in wednesday friday; do
  .venv/bin/python scripts/compute_features.py --edges "data/edges/${day}_w30.parquet" \
      --windows "data/windows/${day}_w30.parquet" --out "results/features/${day}_real.parquet" \
      --day "$day" --tz-offset "$OFFSET" --dt 30
done
```

Очікується: у `monday_clean` немає атакованих вікон; у двох інших кількість атакованих вікон відповідає тривалості інтервалів (середа ≈ 150 вікон, п'ятниця ≈ 40 при Δt = 30 с).

- [ ] **Крок 7: Перевірити, скільком IP належить атакуючий трафік**

```bash
.venv/bin/python - <<'EOF'
import pandas as pd
from specad.ipaddr import int_to_ip
edges = pd.read_parquet("data/edges/friday_w30.parquet")
features = pd.read_parquet("results/features/friday_real.parquet")
attacked = set(features.loc[features.label == 1, "window_id"])
part = edges[edges.window_id.isin(attacked)]
top = part.groupby(["ip_a", "ip_b"])["packets"].sum().sort_values(ascending=False).head(10)
print(top.rename(lambda x: x).to_string())
print("унікальних адрес у атакованих вікнах:", len(set(part.ip_a) | set(part.ip_b)))
EOF
```

Очікується: підтвердження ризику зі специфікації — атака йде з одного-двох IP. Цей результат **прямо цитується в розділі 4 роботи**: він пояснює, чому перевагу спектральних ознак показуємо на синтетиці (E1), а не на E2.

- [ ] **Крок 8: Прогнати всі експерименти**

```bash
.venv/bin/python scripts/run_experiments.py --experiment E1 \
    --edges data/edges/monday_w30.parquet --windows data/windows/monday_w30.parquet
.venv/bin/python scripts/run_experiments.py --experiment E2 \
    --normal-features results/features/monday_clean.parquet \
    --features results/features/friday_real.parquet
.venv/bin/python scripts/run_experiments.py --experiment E2 \
    --normal-features results/features/monday_clean.parquet \
    --features results/features/wednesday_real.parquet \
    --metrics-dir results/metrics/wednesday
.venv/bin/python scripts/run_experiments.py --experiment E3 \
    --edges data/edges/monday_w30.parquet --windows data/windows/monday_w30.parquet
.venv/bin/python scripts/run_experiments.py --experiment E4 \
    --edges data/edges/monday_w30.parquet --windows data/windows/monday_w30.parquet
```

**Прогін E1 робиться у два проходи.** Перший — із типовою сіткою, щоб дістати N* зі звіту. Другий —
із сіткою, згущеною навколо цього N*, наприклад `--n-bots-grid 20,30,40,60,75` при N* ≈ 40. Без
другого проходу порівняння N* з емпіричним порогом не має роздільності: типова сітка
(1, 10, 50, 100, 500, 2000) перестрибує область N* ≈ 30–50, і тоді `n_recall50` показує 50 лише
тому, що між 10 і 50 точок немає. Саме з цього порівняння робиться висновок про заявлену
консервативність умови виявлюваності, тож роздільність тут принципова.

Очікується: CSV і PDF для кожного експерименту. Ключові числа виписати в журнал прогону — саме
вони йдуть у розділ 4 роботи: AUC розрізнення атак і доброякісних спалахів для D1 проти B4 на
сценаріях S1–S4 (очікується рівність) і на S5 (очікується перевага спектра), межа виявлюваності за
k на S5, N* проти емпіричної кривої, F1 на реальних атаках, мілісекунди на вікно.

Зауваження про вартість: для кожної комірки сітки S5 (сторона блоку k × seed) `sensitivity_table`
перераховує ознаки лише вікон, у які покладено блок (`_patched_block_table`, задача 24), а не цілого
дня, як це робить і `feature_table_with_injection` для зіркових сценаріїв. Рівність повному
перерахунку до біта захищає тест `test_block_scenario_patched_table_matches_a_full_recompute`.

- [ ] **Крок 9: Зібрати таблиці розділу 4**

```bash
.venv/bin/python scripts/make_report.py --metrics-dir results/metrics --out docs/results/chapter4.md
```

Очікується: `docs/results/chapter4.md` з таблицями — головне порівняння AUC для D1 проти B4 за
сценаріями, крива recall(N) з розкидом за seed-ами, N* проти кривої виявлення, метрики на реальних
атаках, абляції, вартість вікна. Кожна таблиця підписана файлом-джерелом (шлях відносно
`--metrics-dir`, тож `wednesday/E2.csv` і `w10/E1_w10.csv` теж потрапляють до звіту), і саме з цього
файлу числа переносяться в текст розділу 4. Експеримент, якого ще не прогнано, у звіті названий
прямо. Після кроку 10 скрипт запускається знову: з'являться таблиці для Δt = 10 і 60 с.

- [ ] **Крок 10: Абляція за розміром вікна**

```bash
for dt in 10 60; do
  for day in monday friday; do
    .venv/bin/python scripts/extract_edges.py --pcap "data/raw/$( [ $day = monday ] && echo Monday || echo Friday )-WorkingHours.pcap" \
        --day "$day" --dt "$dt"
  done
done
```

Далі повторити кроки 6 і 8 для `_w10` і `_w60`, передаючи `--dt-label 10` чи `--dt-label 60` і окремі
`--metrics-dir`/`--figures-dir` (наприклад `results/metrics/w10`). Таблиці з різними Δt потім
склеюються за колонкою `dt_label` — це і є абляція за довжиною вікна для розділу 4.

- [ ] **Крок 11: Коміт журналу прогону та результатів**

```bash
git add docs/runs docs/results results/metrics results/figures
git commit -m "Додано журнал прогону на реальних даних і результати експериментів" -m "Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>"
```

---

---

## Задачі після фінальної рецензії

Фінальна рецензія всієї гілки знайшла два критичні дефекти й низку важливих. Задачі 14–18 їх
закривають; порядок відповідає тому, що блокує реальний прогін експериментів.

---

### Задача 14: інжекція має бути видимою для базових методів

**Файли:**
- Змінити: `src/specad/graph.py` (додати `node_packet_entropy`)
- Змінити: `src/specad/features.py` (ознака `entropy_nodes`)
- Змінити: `src/specad/injection.py` (`inject` бере таблицю вікон і оновлює її)
- Змінити: `src/specad/detectors.py` (`ENTROPY_COLUMNS`)
- Змінити: `src/specad/pipeline.py` (`inject_many` повертає й таблицю вікон)
- Змінити: `src/specad/experiments.py` (`sensitivity_table` використовує оновлені вікна)
- Змінити: `scripts/compute_features.py` (три значення замість двох)
- Тест: `tests/test_graph.py`, `tests/test_injection.py`, `tests/test_pipeline.py`, `tests/test_experiments.py`

**Чому.** `compute_feature_table` брав `packets`, `bytes`, `entropy_src`, `entropy_dst` із підсумків
вікон, а інжекція змінювала лише ребра. Тому B1 (обсяг) і B2 (ентропія) структурно не бачили жодної
синтетичної атаки: при шестикратному флуді їхній recall дорівнював нулю для будь-якого N. Порівняння
«спектр проти обсягу» в E1 було б фіктивним, хоча специфікація прямо описує S1 як випадок, де обсяг
теж працює.

Рішення з двох частин:

1. **Обсяг.** `inject` тепер бере таблицю вікон і повертає її оновлену копію: доданими пакетами й
   байтами, а також `n_nodes` і `n_edges`. Заодно це виправляє окремий дефект: час початку вікна
   брався з таблиці ребер, тому інжекція у вікно без фонових ребер підіймала виняток, а реальний
   день такі вікна точно має (і це найцікавіший науково випадок — чиста зірка без фону).
2. **Ентропія.** Ентропії за адресами джерела й отримувача з етапу 1 відтворити з симетризованих
   ребер неможливо (специфікація, розділ 4.2), тож інжекція їх змінити не може. Тому базовий метод
   B2 переходить на `entropy_nodes` — ентропію розподілу пакетів по вузлах графа вікна, яка рахується
   з ребер і тому реагує на інжекцію однаково в E1 і E2. Це безнапрямкова версія ознаки з роботи
   Lakhina та ін., і в тексті роботи цю заміну треба назвати прямо. Старі `entropy_src` і
   `entropy_dst` лишаються як описовий контекст, але для інжектованих вікон стають NaN: вдавати, що
   ми знаємо їх після інжекції, гірше, ніж визнати, що не знаємо.

**Інтерфейси:**
- Споживає: контракти таблиць ребер і вікон; `InjectionConfig`.
- Віддає: `graph.node_packet_entropy(edges) -> float`; ознаку `entropy_nodes` у `window_features`;
  `inject(edges, windows, cfg, start_window, median_packets) -> tuple[pd.DataFrame, pd.DataFrame]`;
  `pipeline.inject_many(...) -> tuple[pd.DataFrame, pd.DataFrame, np.ndarray]`;
  `detectors.ENTROPY_COLUMNS == ("entropy_nodes",)`.

- [ ] **Крок 1: Написати тести, що падають**

Додати в `tests/test_graph.py`:

```python
def test_node_packet_entropy_grows_with_the_number_of_sources():
    from specad.graph import node_packet_entropy

    assert node_packet_entropy(edges([])) == 0.0
    # два вузли по 10 пакетів на спільному ребрі: розподіл рівномірний, ентропія 1 біт
    assert np.isclose(node_packet_entropy(edges([("10.0.0.1", "10.0.0.2", 10)])), 1.0)
    # зірка з трьох листків: центр має 3/6 пакетів, кожен листок 1/6
    star = [("10.0.0.1", "10.0.0.2", 1), ("10.0.0.1", "10.0.0.3", 1), ("10.0.0.1", "10.0.0.4", 1)]
    expected = -(0.5 * np.log2(0.5) + 3 * (1 / 6) * np.log2(1 / 6))
    assert np.isclose(node_packet_entropy(edges(star)), expected)
    # більше джерел — вища ентропія
    wide = [(f"10.0.{i // 256}.{i % 256}", "192.168.10.50", 1) for i in range(50)]
    assert node_packet_entropy(edges(wide)) > node_packet_entropy(edges(star))


def test_node_packet_entropy_ignores_self_loops():
    from specad.graph import node_packet_entropy

    rows = [("10.0.0.1", "10.0.0.1", 99), ("10.0.0.2", "10.0.0.3", 10)]
    assert np.isclose(node_packet_entropy(edges(rows)), 1.0)
```

Додати в `tests/test_injection.py`:

```python
def test_injection_updates_the_window_summary():
    # без цього базові методи за обсягом не бачили б синтетичної атаки взагалі
    edges_df = background()
    windows = windows_for(background())
    cfg = config_for("S1", n_bots=40, victim=VICTIM)
    out_edges, out_windows = inject(edges_df, windows, cfg, start_window=3, median_packets=100.0)
    before = windows.loc[windows["window_id"] == 3].iloc[0]
    after = out_windows.loc[out_windows["window_id"] == 3].iloc[0]
    added_packets = out_edges[(out_edges["window_id"] == 3) & (out_edges["packets"] != 100)]["packets"].sum()
    assert after["packets"] == before["packets"] + added_packets
    assert after["bytes"] > before["bytes"]
    assert after["n_nodes"] == before["n_nodes"] + cfg.n_bots  # жертва вже була вершиною
    assert after["n_edges"] == before["n_edges"] + cfg.n_bots
    # ентропії за адресами після інжекції невідомі, і ми цього не приховуємо
    assert np.isnan(after["entropy_src"]) and np.isnan(after["entropy_dst"])
    # неторкнуті вікна лишаються як були
    untouched = out_windows.loc[out_windows["window_id"] == 4].iloc[0]
    assert untouched["packets"] == before["packets"]
    assert not np.isnan(untouched["entropy_src"])


def test_injection_into_a_window_without_edges_works():
    # реальний день має простої, а вікно без фону — це найчистіша зірка
    edges_df = background()
    windows = windows_for(background())
    edges_df = edges_df[edges_df["window_id"] != 5]
    # підсумок порожнього вікна теж порожній, інакше фікстура суперечила б сама собі
    windows.loc[windows["window_id"] == 5, ["packets", "bytes", "n_nodes", "n_edges"]] = 0
    cfg = config_for("S1", n_bots=20, victim=VICTIM)
    out_edges, out_windows = inject(edges_df, windows, cfg, start_window=5, median_packets=100.0)
    injected = out_edges[out_edges["window_id"] == 5]
    assert len(injected) == 20
    assert injected["win_start_ts"].unique().tolist() == [windows.loc[5, "win_start_ts"]]
    assert out_windows.loc[5, "n_edges"] == 20
    assert out_windows.loc[5, "n_nodes"] == 21  # 20 ботів і жертва
```

і допоміжну функцію на початок того ж файлу, поряд із `background`:

```python
def windows_for(edges: pd.DataFrame) -> pd.DataFrame:
    """Підсумки вікон, що відповідають фоновим ребрам із background()."""
    ids = np.sort(edges["window_id"].unique())
    n = len(ids)
    return pd.DataFrame(
        {
            "window_id": ids.astype(np.int32),
            "win_start_ts": 1000.0 + 30.0 * ids,
            "packets": np.full(n, 100, dtype=np.int64),
            "bytes": np.full(n, 60000, dtype=np.int64),
            "n_nodes": np.full(n, 2, dtype=np.int32),
            "n_edges": np.full(n, 1, dtype=np.int32),
            "entropy_src": np.full(n, 1.0),
            "entropy_dst": np.full(n, 1.0),
            "late_packets": np.zeros(n, dtype=np.int32),
            "self_loop_packets": np.zeros(n, dtype=np.int32),
        }
    )
```

Додати в `tests/test_experiments.py`:

```python
def test_volume_and_entropy_baselines_see_the_attack():
    # S1 за визначенням — випадок, де працює й обсяг. Якщо B1 не бачить флуду, то
    # доданий обсяг не доходить до таблиці ознак, і все порівняння E1 фіктивне
    edges, windows = background(60)
    table = sensitivity_table(
        edges,
        windows,
        scenarios=("S1",),
        n_bots_grid=(200,),
        victim=VICTIM,
        n_positions=5,
        weight="log",
        seeds=(0,),  # один рядок на детектор, щоб індекс був унікальним
    )
    recall = table.set_index("detector")["recall"]
    assert recall["D1"] > 0.8
    assert recall["B1"] > 0.8  # обсяг
    assert recall["B2"] > 0.8  # ентропія по вузлах
```

- [ ] **Крок 2: Запустити тести, переконатися, що падають**

```bash
.venv/bin/pytest tests/test_graph.py tests/test_injection.py tests/test_experiments.py -q
```

Очікується: `ImportError` для `node_packet_entropy`, `TypeError` у `inject` (зайвий аргумент) і
`KeyError: 'B1'` або recall 0.0 у новому тесті експериментів.

- [ ] **Крок 3: Додати `node_packet_entropy` у `src/specad/graph.py`**

```python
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
```

- [ ] **Крок 4: Додати ознаку в `src/specad/features.py`**

У `window_features` після обчислення `top3` додати виклик і поле (решта функції не змінюється):

```python
    from .graph import node_packet_entropy  # поряд з іншими імпортами модуля
```

а в словник, що повертається, — рядок після `"n_edges"`:

```python
        "entropy_nodes": node_packet_entropy(edges),
```

Імпорт додається до наявного рядка імпортів:

```python
from .graph import build_adjacency, node_packet_entropy
```

- [ ] **Крок 5: Переписати `inject` у `src/specad/injection.py`**

```python
def inject(
    edges: pd.DataFrame,
    windows: pd.DataFrame,
    cfg: InjectionConfig,
    start_window: int,
    median_packets: float,
) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Копії ребер і підсумків вікон із доданою атакою у вікнах [start_window, +duration).

    Підсумки вікон оновлюються разом із ребрами: інакше базові методи за обсягом трафіку
    не побачили б синтетичної атаки взагалі й порівняння зі спектральним методом було б
    фіктивним. Час початку вікна беремо з таблиці вікон, а не з ребер: вікно без фонових
    ребер — звичайна річ у реальному дні.

    Ентропії за адресами джерела й отримувача для зачеплених вікон стають NaN: їх не
    відтворити з симетризованих ребер, і підсовувати замість них фонові значення означало
    б тихо брехати. Базовий метод за ентропією працює з entropy_nodes, яка рахується з
    ребер (див. graph.node_packet_entropy).
    """
    exclude = set(edges["ip_a"].tolist()) | set(edges["ip_b"].tolist())
    bots = bot_ips(cfg.n_bots, cfg.seed, exclude)
    per_bot = _packets_per_bot(cfg, median_packets)
    victim = np.uint32(cfg.victim)
    added_bytes = per_bot * cfg.bytes_per_packet

    ts_by_window = windows.set_index("window_id")["win_start_ts"].to_dict()
    out_windows = windows.copy()
    index_by_window = {int(w): i for i, w in enumerate(out_windows["window_id"].tolist())}

    frames = [edges]
    for offset in range(cfg.duration):
        wid = start_window + offset
        if wid not in ts_by_window:
            raise ValueError(f"вікна {wid} немає в таблиці вікон")
        a = np.minimum(bots, victim)
        b = np.maximum(bots, victim)
        frames.append(
            pd.DataFrame(
                {
                    "window_id": np.full(cfg.n_bots, wid, dtype=np.int32),
                    "win_start_ts": np.full(cfg.n_bots, ts_by_window[wid], dtype=np.float64),
                    "ip_a": a.astype(np.uint32),
                    "ip_b": b.astype(np.uint32),
                    "packets": np.full(cfg.n_bots, per_bot, dtype=np.int32),
                    "bytes": np.full(cfg.n_bots, added_bytes, dtype=np.int64),
                }
            )
        )
        label = out_windows.index[index_by_window[wid]]  # не позиція, а мітка індексу
        out_windows.loc[label, "packets"] += cfg.n_bots * per_bot
        out_windows.loc[label, "bytes"] += cfg.n_bots * added_bytes
        out_windows.loc[label, "entropy_src"] = np.nan
        out_windows.loc[label, "entropy_dst"] = np.nan

    out_edges = pd.concat(frames, ignore_index=True)
    out_edges = out_edges.sort_values(["window_id", "ip_a", "ip_b"], ignore_index=True)

    # n_nodes і n_edges перераховуємо з ребер, а не збільшуємо на n_bots: жертва могла й не
    # бути вершиною цього вікна (у вікні без фону її там не було), і тоді приріст інший
    for offset in range(cfg.duration):
        wid = start_window + offset
        part = out_edges[out_edges["window_id"] == wid]
        label = out_windows.index[index_by_window[wid]]
        out_windows.loc[label, "n_nodes"] = len(set(part["ip_a"]) | set(part["ip_b"]))
        out_windows.loc[label, "n_edges"] = len(part)

    return out_edges, out_windows
```

- [ ] **Крок 6: Оновити `ENTROPY_COLUMNS` у `src/specad/detectors.py`**

```python
ENTROPY_COLUMNS = ("entropy_nodes",)
"""Базовий метод B2: ентропія розподілу пакетів по вузлах.

Ентропії за адресами джерела й отримувача тут не годяться: їх неможливо відтворити з
агрегатів ребер, тому синтетична інжекція їх не змінює, і метод був би сліпий до неї.
"""
```

- [ ] **Крок 7: Оновити `inject_many` у `src/specad/pipeline.py`**

```python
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
```

Крім того, у `compute_feature_table` рядок контексту `"entropy_src"`/`"entropy_dst"` лишається як є,
а поле `entropy_nodes` приходить із `**feats`, тож окремих змін там не потрібно.

- [ ] **Крок 8: Оновити виклики в `src/specad/experiments.py`**

У `sensitivity_table` рядки інжекції й обчислення ознак:

```python
            injected_edges, injected_windows, labels = inject_many(edges, windows, cfg, positions)
            features = compute_feature_table(
                injected_edges, injected_windows, weight=weight, labels=labels
            )
```

- [ ] **Крок 9: Оновити `scripts/compute_features.py`**

```python
        edges, windows, labels = inject_many(edges, windows, cfg, positions)
```

- [ ] **Крок 10: Запустити тести**

```bash
.venv/bin/pytest -q -W error
```

Очікується: уся збірка проходить без попереджень. Якщо `test_volume_and_entropy_baselines_see_the_attack`
дає recall нижче порога — не послаблювати тест, а перевірити, чи доданий обсяг справді доходить до
таблиці ознак (`compute_feature_table(...)["packets"]` у зачеплених вікнах має бути більшим).

- [ ] **Крок 11: Коміт**

```bash
git add src/specad/graph.py src/specad/features.py src/specad/injection.py src/specad/detectors.py src/specad/pipeline.py src/specad/experiments.py scripts/compute_features.py tests/
git commit -m "Інжекція тепер видима для базових методів" -m "Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>"
```

---

### Задача 15: локалізація жертви в результатах і чужі атаки в тих самих захопленнях

**Файли:**
- Змінити: `src/specad/experiments.py` (`evaluate_on` рахує локалізацію й відкидає виключені вікна)
- Змінити: `src/specad/labels.py` (`EXCLUDED_CICIDS2017`)
- Змінити: `scripts/compute_features.py` (колонка `excluded`)
- Змінити: `scripts/run_experiments.py` (E2 передає жертву)
- Тест: `tests/test_experiments.py`, `tests/test_labels.py`, `tests/test_run_experiments_cli.py`

**Чому.** Дві окремі знахідки фінальної рецензії.

1. `localization_accuracy` реалізована й протестована, але не викликається нізвідки: ні
   `evaluate_on`, ні E2 її не чіпають. Отже специфікація (розділи 4.5 і 6) вимагає точності
   локалізації top-1 і top-3, а конвеєр не видає жодного числа — і третє твердження новизни
   лишилося б без підтвердження. Маска не була визначена в коді, бо викликача не існувало; тепер
   вона визначена явно: атаковані вікна, у яких детектор підняв тривогу (локалізувати жертву у
   вікні, яке детектор пропустив, сенсу не має).
2. У тих самих захопленнях CIC-IDS2017 є атаки, що не належать до класу DDoS/DoS: Heartbleed у
   середу, PortScan і ботнет ARES у п'ятницю. Вони лишалися з міткою 0, тобто реальний атакуючий
   трафік рахувався хибними тривогами й роздував FPR. Такі вікна не можна рахувати ні атакою (поза
   межами роботи), ні нормою, тож вони відкидаються з оцінювання окремою колонкою.

**Інтерфейси:**
- Споживає: `localization_accuracy` (`evaluate.py`), `label_windows` і `CICIDS2017` (`labels.py`).
- Віддає: `evaluate_on(features, spec, detector, threshold, victim=None) -> dict` із полями
  `top1_accuracy`, `top3_accuracy`, `localized_windows`; `labels.EXCLUDED_CICIDS2017`; колонку
  `excluded` int8 у таблиці ознак.

- [ ] **Крок 1: Написати тести, що падають**

Додати в `tests/test_labels.py`:

```python
def test_excluded_intervals_are_declared_and_do_not_overlap_the_dos_ones():
    from specad.labels import EXCLUDED_CICIDS2017

    assert set(EXCLUDED_CICIDS2017) == {"wednesday", "friday"}
    for day, intervals in EXCLUDED_CICIDS2017.items():
        # сітка прив'язується до дати самого дня: середа і п'ятниця — різні доби
        midnight = f"{intervals[0].start[:10]} 00:00"
        windows = pd.DataFrame(
            {
                "window_id": np.arange(2880, dtype=np.int32),
                "win_start_ts": ts_of(midnight, -3.0) + DT * np.arange(2880),
            }
        )
        dos = label_windows(windows, CICIDS2017[day], dt=DT, tz_offset_hours=-3.0)
        other = label_windows(windows, intervals, dt=DT, tz_offset_hours=-3.0)
        assert other.sum() > 0, day
        # вікно не може бути одночасно DoS-атакою і виключеним: інакше ми б самі себе
        # позбавили частини позитивних прикладів
        assert not np.any((dos == 1) & (other == 1)), day
```

Додати в `tests/test_experiments.py`:

```python
def test_evaluate_on_reports_localization_when_the_victim_is_known():
    # без цього твердження новизни про локалізацію жертви не мало б жодного числа
    from specad.pipeline import compute_feature_table, inject_many
    from specad.injection import config_for

    edges, windows = background(60)
    clean = compute_feature_table(edges, windows)
    cfg = config_for("S1", n_bots=200, victim=VICTIM)
    attacked_edges, attacked_windows, labels = inject_many(edges, windows, cfg, positions=[40, 50])
    attacked = compute_feature_table(attacked_edges, attacked_windows, labels=labels)
    spec = DETECTOR_SPECS[0]
    det, thr = calibrate(clean, spec)
    metrics = evaluate_on(attacked, spec, det, thr, victim=VICTIM)
    assert metrics["localized_windows"] >= 1
    assert metrics["top1_accuracy"] == 1.0
    assert metrics["top3_accuracy"] == 1.0
    # без жертви полів локалізації немає зовсім, а не NaN
    assert "top1_accuracy" not in evaluate_on(attacked, spec, det, thr)


def test_evaluate_on_drops_excluded_windows_from_the_metrics():
    # чужі атаки в тому самому захопленні не повинні рахуватися хибними тривогами
    features = normal_features(600)
    features.loc[100:109, "lambda1_bin"] = 50.0  # сторонній інцидент, не наш клас атак
    spec = DETECTOR_SPECS[0]
    det, thr = calibrate(features.assign(lambda1_bin=normal_features(600)["lambda1_bin"]), spec)
    with_them = evaluate_on(features, spec, det, thr)
    features["excluded"] = 0
    features.loc[100:109, "excluded"] = 1
    without_them = evaluate_on(features, spec, det, thr)
    assert with_them["fp"] > without_them["fp"]
    assert without_them["fpr"] < with_them["fpr"]
```

Додати в `tests/test_run_experiments_cli.py` у кінець тесту E2:

```python
    assert {"top1_accuracy", "top3_accuracy", "localized_windows"} <= set(table.columns)
    assert table["top1_accuracy"].iloc[0] == 1.0
```

- [ ] **Крок 2: Запустити тести, переконатися, що падають**

```bash
.venv/bin/pytest tests/test_labels.py tests/test_experiments.py tests/test_run_experiments_cli.py -q
```

Очікується: `ImportError` для `EXCLUDED_CICIDS2017`, `TypeError` про зайвий аргумент `victim`
і відсутня колонка в CSV для E2.

- [ ] **Крок 3: Додати виключені інтервали в `src/specad/labels.py`**

Після визначення `CICIDS2017`:

```python
EXCLUDED_CICIDS2017: dict[str, tuple[AttackInterval, ...]] = {
    "wednesday": (
        AttackInterval("Heartbleed", "2017-07-05 15:12", "2017-07-05 15:32", "192.168.10.51"),
    ),
    "friday": (
        AttackInterval("Botnet ARES", "2017-07-07 10:02", "2017-07-07 11:02", "192.168.10.15"),
        AttackInterval("PortScan", "2017-07-07 13:55", "2017-07-07 15:29", "192.168.10.50"),
    ),
}
"""Атаки в тих самих захопленнях, які не належать до класу DDoS/DoS.

Такі вікна не можна рахувати ні атакою (вони поза межами роботи), ні нормою: у них справді
є атакуючий трафік, і він роздував би частку хибних тривог. Тому в оцінюванні вони
відкидаються. Інтервали, як і в CICIDS2017, підлягають звірці з документацією датасету.
"""
```

- [ ] **Крок 4: Оновити `evaluate_on` у `src/specad/experiments.py`**

```python
def evaluate_on(
    features: pd.DataFrame,
    spec: DetectorSpec,
    detector,
    threshold: float,
    victim: int | None = None,
) -> dict:
    """Метрики детектора на таблиці ознак із колонкою label.

    Оцінки рахуються на всьому ряді (EWMA причинне), а вже потім вікна з колонкою
    excluded == 1 відкидаються з метрик: це атаки іншого класу в тому самому захопленні,
    які не можна рахувати ні атакою, ні нормою.

    Якщо передано victim, додаються точність локалізації top-1 і top-3 — саме звідси
    беруться числа для твердження новизни про локалізацію жертви. Маска — атаковані вікна,
    у яких детектор підняв тривогу: локалізувати жертву у пропущеному вікні сенсу не має.
    """
    X = features[list(spec.columns)].to_numpy(dtype=np.float64)
    scores = detector.score(X)
    y_pred = alarms(scores, threshold).astype(int)
    y_true = features["label"].to_numpy().astype(int)
    keep = (
        features["excluded"].to_numpy() == 0
        if "excluded" in features.columns
        else np.ones(len(features), dtype=bool)
    )
    out = window_metrics(y_true[keep], y_pred[keep], scores[keep])
    out.update(detection_delay(y_true, y_pred))
    out["detector"] = spec.name
    out["threshold"] = float(threshold)
    if victim is not None and "victim_top1" in features.columns:
        located = localization_accuracy(
            np.full(len(features), victim, dtype=np.uint32),
            features["victim_top1"].to_numpy(),
            list(features["victim_top3"]),
            (y_pred == 1) & (y_true == 1) & keep,
        )
        out["top1_accuracy"] = located["top1_accuracy"]
        out["top3_accuracy"] = located["top3_accuracy"]
        out["localized_windows"] = located["n_windows"]
    return out
```

Імпорт на початку модуля доповнюється:

```python
from .evaluate import detection_delay, localization_accuracy, window_metrics
```

А в `sensitivity_table` виклик отримує жертву:

```python
                metrics = evaluate_on(features, spec, det, thr, victim=victim)
```

- [ ] **Крок 5: Додати колонку `excluded` у `scripts/compute_features.py`**

Імпорт доповнюється:

```python
from specad.labels import CICIDS2017, EXCLUDED_CICIDS2017, label_windows  # noqa: E402
```

У гілці реальної розмітки:

```python
    elif args.day in CICIDS2017:
        labels = label_windows(windows, CICIDS2017[args.day], args.dt, args.tz_offset)
        excluded = label_windows(
            windows, EXCLUDED_CICIDS2017[args.day], args.dt, args.tz_offset
        )
        meta = {"scenario": f"real:{args.day}", "n_bots": 0, "volume_ratio": 0.0}
```

а після побудови таблиці, перед записом:

```python
    table = compute_feature_table(edges, windows, weight=args.weight, labels=labels, meta=meta)
    table["excluded"] = excluded if excluded is not None else np.int8(0)
```

де `excluded = None` ініціалізується поряд з `labels = None`, а `import numpy as np` додається до
імпортів скрипта.

- [ ] **Крок 6: Передати жертву в E2 у `scripts/run_experiments.py`**

```python
            rows.append(evaluate_on(attacked, spec, det, thr, victim=ip_to_int(args.victim)))
```

- [ ] **Крок 7: Запустити тести**

```bash
.venv/bin/pytest -q -W error
```

Очікується: уся збірка проходить без попереджень.

- [ ] **Крок 8: Коміт**

```bash
git add src/specad/experiments.py src/specad/labels.py scripts/compute_features.py scripts/run_experiments.py tests/
git commit -m "Локалізація жертви потрапляє в результати, чужі атаки відкидаються" -m "Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>"
```

---

### Задача 16: чесність і вартість експерименту E1

**Файли:**
- Змінити: `src/specad/pipeline.py` (`compute_feature_table(..., only_windows=None)`, `feature_table_with_injection`)
- Змінити: `src/specad/experiments.py` (`sensitivity_table`: кеш чистої таблиці, seeds, інтенсивність, `fpr_heldout`, k з порога)
- Змінити: `scripts/run_experiments.py` (`--seeds`, `--volume-ratios`, новий `plot_e1`)
- Тест: `tests/test_pipeline.py`, `tests/test_experiments.py`, `tests/test_run_experiments_cli.py`

**Чому.** Чотири знахідки фінальної рецензії, усі про те, як читаються числа E1.

1. **Вартість.** Для кожної комірки сітки перераховувалися ознаки цілого дня, хоча інжекція змінює
   20 вікон із майже трьох тисяч. На реальному дні 4 сценарії × 6 значень N — це години, а з осями
   інтенсивності й seed-ів стало б десятками годин. Тому чиста таблиця ознак рахується один раз, а
   для кожної конфігурації перераховуються лише зачеплені вікна.
2. **FPR міряли там, де налаштовували.** `evaluate_on` рахував частку хибних тривог по всьому дню,
   включно з вікнами, на яких детектор навчався і на яких обирався поріг. Специфікація (розділ 4.3)
   відводить для цього останні 20 %. Додається окрема колонка `fpr_heldout`.
3. **N\* рахувався при k = 3.0**, тоді як поріг D1 — це 99-й процентиль оцінок, тобто для нормального
   фону приблизно k = 2.33. Рисунок E1 порівнює теоретичний поріг з емпіричною кривою, тож 50 %
   розбіжності в самій величині, яку робота перевіряє, недопустимі. Оскільки оцінка D1 — це
   max |z|, а поріг виражений у тих самих одиницях, k береться просто з порога D1.
4. **Recall подавався без невизначеності.** 20 інжектованих позицій дають біноміальну похибку до
   ±11 відсоткових пунктів, а крива малювалася по одному seed. Тепер сітка проходиться для кількох
   seed-ів, а рисунок показує середнє зі смугою мінімум–максимум.

Заодно з'являється ось вісь інтенсивності, якої вимагає специфікація (розділ 6, E1: «recall залежно
від N **та від інтенсивності**»), і зникає подвійна робота в E3.

**Інтерфейси:**
- Віддає: `compute_feature_table(..., only_windows=None)`;
  `feature_table_with_injection(clean, edges, windows, cfg, positions, weight="log", meta=None) -> pd.DataFrame`;
  `sensitivity_table(..., seeds=(0, 1, 2), volume_ratios=(None,))` з колонками `seed`,
  `volume_ratio`, `fpr_heldout`, `k_from_threshold`.

- [ ] **Крок 1: Написати тести, що падають**

Додати в `tests/test_pipeline.py`:

```python
def test_only_windows_computes_a_subset():
    edges, windows = background(6)
    table = compute_feature_table(edges, windows, only_windows=[1, 4])
    assert table["window_id"].tolist() == [1, 4]


def test_patched_feature_table_matches_a_full_recompute():
    # це та сама таблиця, що й при повному перерахунку, лише дешевша:
    # інакше оптимізація тихо змінювала б числа експерименту
    from specad.pipeline import feature_table_with_injection

    edges, windows = background(20)
    clean = compute_feature_table(edges, windows)
    cfg = config_for("S1", n_bots=30, victim=VICTIM)
    patched = feature_table_with_injection(clean, edges, windows, cfg, positions=[5, 9])
    full_edges, full_windows, labels = inject_many(edges, windows, cfg, positions=[5, 9])
    full = compute_feature_table(full_edges, full_windows, labels=labels)
    pd.testing.assert_frame_equal(patched[full.columns], full)
```

Додати в `tests/test_experiments.py`:

```python
def test_sensitivity_table_reports_seeds_and_held_out_fpr():
    edges, windows = background(60)
    table = sensitivity_table(
        edges,
        windows,
        scenarios=("S1",),
        n_bots_grid=(50,),
        victim=VICTIM,
        n_positions=3,
        weight="log",
        seeds=(0, 1),
    )
    assert sorted(table["seed"].unique()) == [0, 1]
    assert len(table) == 2 * len(DETECTOR_SPECS)
    assert (table["fpr_heldout"] <= 0.05).all()
    # k для N* — це сам поріг D1, а не константа; на сталій фікстурі обидва дорівнюють
    # нулю, тому порівнюємо з порогом, а не з «не 3.0»
    clean = compute_feature_table(edges, windows)
    _, threshold = calibrate(clean, DETECTOR_SPECS[0])
    assert table["k_from_threshold"].iloc[0] == threshold


def test_intensity_axis_is_swept():
    edges, windows = background(40)
    table = sensitivity_table(
        edges,
        windows,
        scenarios=("S2",),
        n_bots_grid=(50,),
        victim=VICTIM,
        n_positions=3,
        seeds=(0,),
        volume_ratios=(0.2, 2.0),
    )
    assert sorted(table["volume_ratio"].unique()) == [0.2, 2.0]
    assert len(table) == 2 * len(DETECTOR_SPECS)
```

Додати в `tests/test_run_experiments_cli.py` у тест E1, після читання CSV:

```python
    assert {"seed", "volume_ratio", "fpr_heldout", "k_from_threshold"} <= set(table.columns)
    assert sorted(table["seed"].unique()) == [0, 1]
```

і в самій команді цього тесту додати `"--seeds", "0,1",`.

- [ ] **Крок 2: Запустити тести, переконатися, що падають**

```bash
.venv/bin/pytest tests/test_pipeline.py tests/test_experiments.py -q
```

Очікується: `TypeError` про невідомий аргумент `only_windows`, `ImportError` для
`feature_table_with_injection` і `KeyError: 'seed'`.

- [ ] **Крок 3: Оновити `compute_feature_table` у `src/specad/pipeline.py`**

Підпис і початок циклу:

```python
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
    empty = edges.iloc[0:0]
    groups = {int(key): group for key, group in edges.groupby("window_id")}
    wanted = None if only_windows is None else {int(w) for w in only_windows}
    rows: list[dict] = []
    for i, w in enumerate(windows.itertuples(index=False)):
        wid = int(w.window_id)
        if wanted is not None and wid not in wanted:
            continue
```

Решта тіла функції не змінюється.

- [ ] **Крок 4: Додати `feature_table_with_injection` у `src/specad/pipeline.py`**

```python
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
```

- [ ] **Крок 5: Переписати `sensitivity_table` у `src/specad/experiments.py`**

```python
def sensitivity_table(
    edges: pd.DataFrame,
    windows: pd.DataFrame,
    scenarios: Sequence[str],
    n_bots_grid: Sequence[int],
    victim: int,
    n_positions: int = 20,
    weight: str = "log",
    fpr_target: float = 0.01,
    seeds: Sequence[int] = (0, 1, 2),
    volume_ratios: Sequence[float | None] = (None,),
    specs: Sequence[DetectorSpec] = DETECTOR_SPECS,
) -> pd.DataFrame:
    """E1: recall залежно від сценарію, кількості джерел, інтенсивності та детектора.

    Калібрування — на чистих ознаках того ж дня, оцінювання — на ознаках з інжекцією.
    Кожна конфігурація проходиться для кількох seed-ів, бо при 20 інжектованих позиціях
    біноміальна похибка recall досягає ±11 відсоткових пунктів, і крива по одному seed
    була б читанням шуму.

    fpr_heldout міряється на відкладеній частині чистого дня — тій, якої не бачили ні
    навчання, ні вибір порога. k для N* береться з порога D1: його оцінка це max |z|,
    тобто теоретичний і емпіричний пороги виражені в одних одиницях (константа 3.0
    лишається тільки як запасний варіант, якщо спектрального детектора в наборі немає).
    """
    from .injection import choose_start_windows

    clean = compute_feature_table(edges, windows, weight=weight)
    calibrated = {spec.name: (spec, *calibrate(clean, spec, fpr_target)) for spec in specs}

    _, _, held_out = time_split(len(clean))
    heldout_fpr: dict[str, float] = {}
    for name, (spec, det, thr) in calibrated.items():
        scores = det.score(clean[list(spec.columns)].to_numpy(dtype=np.float64))
        heldout_fpr[name] = float(alarms(scores[held_out], thr).mean())

    victim_degree = float(
        ((edges["ip_a"] == victim) | (edges["ip_b"] == victim))
        .groupby(edges["window_id"])
        .sum()
        .median()
    )
    spectral = [
        spec
        for spec in specs
        if spec.kind == "robust_z" and tuple(spec.columns) == tuple(SPECTRAL_COLUMNS)
    ]
    k = float(calibrated[spectral[0].name][2]) if spectral else 3.0
    n_star = detectability_threshold(clean["lambda1_bin"].to_numpy(), victim_degree, k=k)

    rows: list[dict] = []
    for scenario in scenarios:
        # S3 — сценарій одного джерела, тож сітка кількості ботів до нього не застосовується
        grid = (1,) if scenario == "S3" else tuple(int(x) for x in n_bots_grid)
        for n_bots in grid:
            for ratio in volume_ratios:
                for seed in seeds:
                    overrides: dict = {"seed": int(seed)}
                    if ratio is not None:
                        overrides["volume_ratio"] = float(ratio)
                    cfg = config_for(scenario, n_bots=int(n_bots), victim=victim, **overrides)
                    positions = choose_start_windows(windows, n_positions, cfg.duration, int(seed))
                    features = feature_table_with_injection(
                        clean, edges, windows, cfg, positions, weight=weight
                    )
                    for name, (spec, det, thr) in calibrated.items():
                        metrics = evaluate_on(features, spec, det, thr, victim=victim)
                        rows.append(
                            {
                                "scenario": scenario,
                                "n_bots": int(n_bots),
                                "volume_ratio": cfg.volume_ratio,
                                "seed": int(seed),
                                "victim_degree": victim_degree,
                                "n_star": n_star,
                                "k_from_threshold": k,
                                "fpr_heldout": heldout_fpr[name],
                                **metrics,
                            }
                        )
    return pd.DataFrame(rows)
```

Імпорти модуля доповнюються:

```python
from .pipeline import compute_feature_table, feature_table_with_injection
```

(`inject_many` звідси більше не потрібен), а також `alarms` і `SPECTRAL_COLUMNS` із `detectors`,
якщо їх там ще немає.

- [ ] **Крок 6: Оновити `scripts/run_experiments.py`**

Нові аргументи:

```python
    ap.add_argument("--seeds", default="0,1,2", help="seed-и для повторів кожної конфігурації")
    ap.add_argument(
        "--volume-ratios",
        default="",
        help="перелік інтенсивностей у частках медіани вікна; порожньо — типова для сценарію",
    )
```

Допоміжні перетворення поряд із читанням `--n-bots-grid` (у гілках E1 і E3):

```python
            seeds=tuple(int(x) for x in args.seeds.split(",")),
            volume_ratios=(
                tuple(float(x) for x in args.volume_ratios.split(","))
                if args.volume_ratios
                else (None,)
            ),
```

Новий `plot_e1`:

```python
def plot_e1(table: pd.DataFrame, path: Path) -> None:
    """Криві recall(N): стовпець на сценарій, рядок на інтенсивність.

    Середнє по seed-ах зі смугою мінімум–максимум: при 20 позиціях біноміальна похибка
    recall досягає ±11 в. п., тож одинична крива виглядала б точнішою, ніж вона є.
    Інтенсивності розведені по рядках, а не змішані в одну криву: це різні експерименти.
    """
    scenarios = sorted(table["scenario"].unique())
    ratios = sorted(table["volume_ratio"].unique())
    fig, axes = plt.subplots(
        len(ratios),
        len(scenarios),
        figsize=(5 * len(scenarios), 4 * len(ratios)),
        squeeze=False,
    )
    for row, ratio in enumerate(ratios):
        for col, scenario in enumerate(scenarios):
            ax = axes[row][col]
            part = table[(table["scenario"] == scenario) & (table["volume_ratio"] == ratio)]
            for detector in sorted(part["detector"].unique()):
                sub = part[part["detector"] == detector]
                stats = sub.groupby("n_bots")["recall"].agg(["mean", "min", "max"]).sort_index()
                ax.plot(stats.index, stats["mean"], marker="o", label=detector)
                if sub["seed"].nunique() > 1:
                    ax.fill_between(stats.index, stats["min"], stats["max"], alpha=0.15)
            if len(part):
                n_star = float(part["n_star"].iloc[0])
                if n_star > 0:
                    ax.axvline(n_star, color="gray", linestyle="--", label=f"N* ≈ {n_star:.0f}")
            ax.set_xscale("log")
            ax.set_xlabel("кількість джерел N")
            ax.set_ylabel("recall")
            ax.set_title(f"{scenario}, інтенсивність ×{ratio:g}")
            ax.set_ylim(-0.05, 1.05)
            ax.legend(fontsize=8)
    fig.tight_layout()
    fig.savefig(path)
    plt.close(fig)
```

- [ ] **Крок 7: Запустити тести**

```bash
.venv/bin/pytest -q -W error
```

Очікується: уся збірка проходить без попереджень. Якщо
`test_patched_feature_table_matches_a_full_recompute` падає на різниці — це означає, що дешевий
шлях дає інші числа, ніж повний перерахунок, і виправляти треба саме його, а не тест.

- [ ] **Крок 8: Коміт**

```bash
git add src/specad/pipeline.py src/specad/experiments.py scripts/run_experiments.py tests/
git commit -m "E1: seed-и, вісь інтенсивності, чесний FPR і дешевий перебір" -m "Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>"
```

---

### Задача 17: параметри в артефактах, незалежні seed-и й дешева інжекція

**Файли:**
- Змінити: `src/specad/injection.py` (`_attack_frame`, незалежні seed-и)
- Змінити: `src/specad/pipeline.py` (`inject_many` з одним concat; `FEATURE_DTYPES`)
- Змінити: `src/specad/io_pcap.py` (перевірка типу каналу)
- Змінити: `scripts/extract_edges.py` (суфікс для вибірки)
- Змінити: `scripts/compute_features.py` (усі параметри в метаданих, обов'язковий `--tz-offset`)
- Змінити: `scripts/run_experiments.py` (`dt_label` в іменах файлів, `plot_e3` по сценаріях)
- Тест: `tests/test_injection.py`, `tests/test_pipeline.py`, `tests/test_io_pcap.py`,
  `tests/test_extract_edges_cli.py`, `tests/test_run_experiments_cli.py`

**Чому.** Решта важливих знахідок фінальної рецензії та замірів задачі 16.

1. **Вартість інжекції.** Кожен виклик `inject` робив concat і сортування всієї денної таблиці
   ребер, тож для 20 позицій день перебудовувався 20 разів. Заміри показали, що після кешування
   чистих ознак саме це стало вузьким місцем. Тепер ребра атак збираються в список і доклеюються
   одним concat.
2. **Seed-и не були незалежні.** Позиція отримувала seed `cfg.seed + i`, тому seed 0 з позицією 1
   і seed 1 з позицією 0 давали той самий ботнет. Для оцінки розкиду recall це погано: повтори
   виявилися б корелованими. Тепер seed позиції походить від `SeedSequence([cfg.seed, i])`.
3. **Параметри, що визначають числа, не зберігалися.** У таблиці ознак були лише `scenario`,
   `n_bots` і `volume_ratio`. Не було ні `seed`, ні `duration`, ні `positions`, ні `dt`, ні —
   найважливіше — `tz_offset`. До того ж `--tz-offset` мав значення за замовчуванням −3.0: хто
   забув прапорець, діставав правдоподібну розмітку з вгаданого зсуву, хоча весь сенс
   `check_timezone.py` у тому, що зсув міряють. Тепер зсув обов'язковий разом із `--day`.
4. **`--max-packets` писав ті самі імена файлів**, що й повний прогін, тож швидка перевірка на
   вибірці могла затерти денні агрегати, і далі всі числа були б хибні, а в артефактах жодного
   слова про це.
5. **Тип каналу не перевірявся.** Для не-Ethernet захоплення розбір кадрів дав би тихо неповні
   дані. Три рядки перевірки — дешева страховка на єдиному вході, який не можна відтворити.
6. **Абляція за Δt затирала себе.** E3 для 10, 30 і 60 с писав той самий `E3.csv`, тобто
   лишався файл, що виглядає як повна абляція, а містить одну довжину вікна.
7. **Рисунок E3 усереднював сценарії.** Після задачі 11 він уже не зводив усе в одну смужку, але
   лінія досі змішувала S1, S2 і S4 при тому ж N, та ще й S3 з його одним важким джерелом.

**Інтерфейси:**
- Віддає: `injection._attack_frame(cfg, wid, win_start_ts, per_bot, bots) -> pd.DataFrame`;
  `pipeline.inject_many` без змін у підписі, але з одним concat; колонки `seed`, `duration`,
  `positions`, `dt`, `tz_offset` у таблиці ознак; імена файлів `E1_w30.csv` тощо.

- [ ] **Крок 1: Написати тести, що падають**

Додати в `tests/test_injection.py`:

```python
def test_positions_of_different_seeds_use_different_botnets():
    # seed позиції мусить залежати від обох чисел: інакше seed 0 з позицією 1 і seed 1 з
    # позицією 0 давали б той самий ботнет, і повтори в E1 були б корельовані
    from specad.pipeline import inject_many

    edges = background()
    windows = windows_for(background())
    first, _, _ = inject_many(edges, windows, config_for("S1", n_bots=10, victim=VICTIM, seed=0), [1, 2])
    second, _, _ = inject_many(edges, windows, config_for("S1", n_bots=10, victim=VICTIM, seed=1), [1, 2])

    def bots_in(frame, wid):
        part = frame[(frame["window_id"] == wid) & (frame["packets"] != 100)]
        return set(part["ip_a"]) | set(part["ip_b"])

    assert bots_in(first, 2) != bots_in(second, 1)
    assert bots_in(first, 1) != bots_in(first, 2)
```

Додати в `tests/test_io_pcap.py`:

```python
def test_non_ethernet_capture_is_rejected(tmp_path):
    # розбір кадрів не-Ethernet захоплення дав би тихо неповні дані
    p = tmp_path / "raw.pcap"
    with open(p, "wb") as fh:
        writer = dpkt.pcap.Writer(fh, linktype=dpkt.pcap.DLT_RAW)
        writer.writepkt(b"\x45\x00\x00\x14" + b"\x00" * 16, ts=1.0)
    with pytest.raises(ValueError, match="Ethernet"):
        list(iter_packets(p))
```

Додати в `tests/test_extract_edges_cli.py`:

```python
def test_sample_run_does_not_overwrite_a_full_day(tmp_path):
    pcap = tmp_path / "monday.pcap"
    write_pcap(
        pcap,
        [
            (1000.0, ip_packet("10.0.0.1", "10.0.0.2")),
            (1001.0, ip_packet("10.0.0.1", "10.0.0.3")),
        ],
    )
    out = tmp_path / "data"
    assert run_cli("--pcap", str(pcap), "--day", "monday", "--dt", "30", "--out-dir", str(out)).returncode == 0
    assert run_cli(
        "--pcap", str(pcap), "--day", "monday", "--dt", "30", "--out-dir", str(out), "--max-packets", "1"
    ).returncode == 0
    names = sorted(path.name for path in (out / "edges").iterdir())
    assert names == ["monday_w30.parquet", "monday_w30_sample1.parquet"]
```

Додати в `tests/test_pipeline.py`:

```python
def test_cli_records_every_parameter_that_shapes_the_numbers(tmp_path):
    edges, windows = background()
    edges_path, windows_path = tmp_path / "e.parquet", tmp_path / "w.parquet"
    out_path = tmp_path / "features.parquet"
    edges.to_parquet(edges_path, index=False)
    windows.to_parquet(windows_path, index=False)
    cmd = [
        sys.executable, str(Path("scripts/compute_features.py")),
        "--edges", str(edges_path), "--windows", str(windows_path), "--out", str(out_path),
        "--inject", "S1", "--n-bots", "50", "--victim", "192.168.10.50",
        "--positions", "2", "--duration", "2", "--seed", "7", "--dt", "30",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    table = pd.read_parquet(out_path)
    row = table.iloc[0]
    assert row["seed"] == 7 and row["duration"] == 2 and row["positions"] == 2
    assert row["dt"] == 30.0 and row["bytes_per_packet"] == 500
    assert np.isnan(row["tz_offset"])  # інжекція, реального зсуву тут немає


def test_real_labelling_requires_a_measured_offset(tmp_path):
    edges, windows = background()
    edges_path, windows_path = tmp_path / "e.parquet", tmp_path / "w.parquet"
    edges.to_parquet(edges_path, index=False)
    windows.to_parquet(windows_path, index=False)
    cmd = [
        sys.executable, str(Path("scripts/compute_features.py")),
        "--edges", str(edges_path), "--windows", str(windows_path),
        "--out", str(tmp_path / "f.parquet"), "--day", "friday",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    # зсув вимірюють, а не вгадують, тож без нього розмітка реального дня не робиться
    assert proc.returncode == 2 and "--tz-offset" in proc.stderr
```

Додати в `tests/test_run_experiments_cli.py`:

```python
def test_window_length_label_goes_into_the_file_name(tmp_path):
    # інакше прогони для 10, 30 і 60 с затирали б один файл
    edges_path, windows_path = prepare(tmp_path)
    for dt_label in ("10", "60"):
        proc = run_e4(tmp_path, edges_path, windows_path, dt_label)
        assert proc.returncode == 0, proc.stderr
    names = sorted(path.name for path in (tmp_path / "metrics").iterdir())
    assert names == ["E4_w10.csv", "E4_w60.csv"]
```

і допоміжну функцію поряд із `prepare`:

```python
def run_e4(tmp_path, edges_path, windows_path, dt_label: str) -> subprocess.CompletedProcess:
    cmd = [
        sys.executable, str(Path("scripts/run_experiments.py")),
        "--experiment", "E4",
        "--edges", str(edges_path),
        "--windows", str(windows_path),
        "--dt-label", dt_label,
        "--metrics-dir", str(tmp_path / "metrics"),
        "--figures-dir", str(tmp_path / "figures"),
    ]
    return subprocess.run(cmd, capture_output=True, text=True)
```

- [ ] **Крок 2: Запустити тести, переконатися, що падають**

```bash
.venv/bin/pytest tests/test_injection.py tests/test_io_pcap.py tests/test_extract_edges_cli.py tests/test_pipeline.py tests/test_run_experiments_cli.py -q
```

Очікується: однакові ботнети в тесті seed-ів, відсутній виняток про Ethernet, однакові імена
файлів, `KeyError: 'seed'` і код виходу 0 замість 2 у тесті обов'язкового зсуву.

- [ ] **Крок 3: Винести побудову ребер атаки в `src/specad/injection.py`**

```python
def _attack_frame(
    cfg: InjectionConfig, wid: int, win_start_ts: float, per_bot: int, bots: np.ndarray
) -> pd.DataFrame:
    """Ребра однієї атаки в одному вікні."""
    victim = np.uint32(cfg.victim)
    return pd.DataFrame(
        {
            "window_id": np.full(len(bots), wid, dtype=np.int32),
            "win_start_ts": np.full(len(bots), win_start_ts, dtype=np.float64),
            "ip_a": np.minimum(bots, victim).astype(np.uint32),
            "ip_b": np.maximum(bots, victim).astype(np.uint32),
            "packets": np.full(len(bots), per_bot, dtype=np.int32),
            "bytes": np.full(len(bots), per_bot * cfg.bytes_per_packet, dtype=np.int64),
        }
    )
```

`inject` переписується через нього (решта логіки та сама, зокрема перерахунок `n_nodes`/`n_edges`):

```python
    frames = [edges]
    for offset in range(cfg.duration):
        wid = start_window + offset
        if wid not in ts_by_window:
            raise ValueError(f"вікна {wid} немає в таблиці вікон")
        frames.append(_attack_frame(cfg, wid, ts_by_window[wid], per_bot, bots))
```

а також додається похідний seed позиції:

```python
def position_seed(seed: int, position_index: int) -> int:
    """Seed ботнету для позиції: залежить від обох чисел.

    Проста сума seed + індекс робила б повтори корельованими: seed 0 з позицією 1 і seed 1
    з позицією 0 дали б той самий ботнет.
    """
    return int(np.random.SeedSequence([int(seed), int(position_index)]).generate_state(1)[0])
```

- [ ] **Крок 4: Переписати `inject_many` у `src/specad/pipeline.py`**

```python
def inject_many(
    edges: pd.DataFrame,
    windows: pd.DataFrame,
    cfg: InjectionConfig,
    positions: Sequence[int],
) -> tuple[pd.DataFrame, pd.DataFrame, np.ndarray]:
    """Інжекція в кілька початкових вікон.

    Повертає (ребра, підсумки вікон, мітки). Ребра атак збираються в список і доклеюються
    одним concat: окремий concat і сортування денної таблиці на кожну позицію були вузьким
    місцем перебору (заміри в задачі 16).

    Seed кожної позиції походить від (cfg.seed, номер позиції), тож ботнети різні й між
    позиціями, і між повторами, але все лишається відтворюваним.
    """
    median_packets = median_window_packets(windows)
    labels = np.zeros(len(windows), dtype=np.int8)
    id_to_row = {int(w): i for i, w in enumerate(windows["window_id"].tolist())}
    ts_by_window = windows.set_index("window_id")["win_start_ts"].to_dict()
    out_windows = windows.copy()

    exclude = set(edges["ip_a"].tolist()) | set(edges["ip_b"].tolist())
    frames = [edges]
    for i, start in enumerate(positions):
        cfg_i = replace(cfg, seed=position_seed(cfg.seed, i))
        bots = bot_ips(cfg_i.n_bots, cfg_i.seed, exclude)
        exclude |= set(int(ip) for ip in bots)
        per_bot = packets_per_bot(cfg_i, median_packets)
        for offset in range(cfg_i.duration):
            wid = int(start) + offset
            if wid not in ts_by_window:
                raise ValueError(f"вікна {wid} немає в таблиці вікон")
            frames.append(_attack_frame(cfg_i, wid, ts_by_window[wid], per_bot, bots))
            row = out_windows.index[id_to_row[wid]]
            out_windows.loc[row, "packets"] += cfg_i.n_bots * per_bot
            out_windows.loc[row, "bytes"] += cfg_i.n_bots * per_bot * cfg_i.bytes_per_packet
            out_windows.loc[row, "entropy_src"] = np.nan
            out_windows.loc[row, "entropy_dst"] = np.nan
            labels[id_to_row[wid]] = 1

    out_edges = pd.concat(frames, ignore_index=True).sort_values(
        ["window_id", "ip_a", "ip_b"], ignore_index=True
    )
    touched = sorted({int(w) for w in np.flatnonzero(labels)})
    for row_index in touched:
        wid = int(windows["window_id"].iloc[row_index])
        part = out_edges[out_edges["window_id"] == wid]
        row = out_windows.index[row_index]
        out_windows.loc[row, "n_nodes"] = len(set(part["ip_a"]) | set(part["ip_b"]))
        out_windows.loc[row, "n_edges"] = len(part)
    return out_edges, out_windows, labels
```

Імпорти модуля доповнюються:

```python
from .injection import InjectionConfig, _attack_frame, bot_ips, inject, packets_per_bot, position_seed
```

а в `injection.py` приватна `_packets_per_bot` перейменовується на `packets_per_bot` (її тепер
використовує і `pipeline`), із тим самим тілом.

До `FEATURE_DTYPES` додаються нові колонки:

```python
    "seed": "int32",
    "duration": "int32",
    "positions": "int32",
    "bytes_per_packet": "int32",
```

- [ ] **Крок 5: Перевірка типу каналу в `src/specad/io_pcap.py`**

```python
def _reader(fh: BinaryIO):
    """PCAP чи PCAPNG — визначаємо за магічними байтами; канал має бути Ethernet."""
    magic = fh.read(4)
    fh.seek(0)
    reader = dpkt.pcapng.Reader(fh) if magic == PCAPNG_MAGIC else dpkt.pcap.Reader(fh)
    link_type = reader.datalink()
    if link_type != dpkt.pcap.DLT_EN10MB:
        raise ValueError(
            f"захоплення записане не з Ethernet (datalink={link_type}): розбір кадрів дав би "
            "тихо неповні дані, тож читання припинено"
        )
    return reader
```

- [ ] **Крок 6: Суфікс вибірки в `scripts/extract_edges.py`**

```python
    # вибірка не має затирати денні агрегати: далі всі числа були б хибні, і в артефактах
    # про це не було б жодного слова
    sample = f"_sample{args.max_packets}" if args.max_packets else ""
    tag = f"{args.day}_w{args.dt:g}{sample}"
```

- [ ] **Крок 7: Параметри й обов'язковий зсув у `scripts/compute_features.py`**

```python
    ap.add_argument(
        "--tz-offset",
        type=float,
        default=None,
        help="зсув локального часу датасету; вимірюється scripts/check_timezone.py",
    )
```

після `args = ap.parse_args()`:

```python
    if args.day in CICIDS2017 and args.tz_offset is None:
        ap.error(
            "--tz-offset обов'язковий разом із --day: зсув вимірюють "
            "(scripts/check_timezone.py), а не вгадують"
        )
```

метадані:

```python
    meta = {
        "scenario": "",
        "n_bots": 0,
        "volume_ratio": 0.0,
        "duration": 0,
        "positions": 0,
        "seed": args.seed,
        "bytes_per_packet": 0,
        "dt": args.dt,
        "tz_offset": float("nan"),
    }

    if args.inject:
        ...
        meta.update(
            {
                "scenario": cfg.scenario,
                "n_bots": cfg.n_bots,
                "volume_ratio": cfg.volume_ratio,
                "duration": cfg.duration,
                "positions": len(positions),
                "bytes_per_packet": cfg.bytes_per_packet,
            }
        )
    elif args.day in CICIDS2017:
        ...
        meta.update({"scenario": f"real:{args.day}", "tz_offset": args.tz_offset})
```

- [ ] **Крок 8: Імена файлів і рисунок E3 у `scripts/run_experiments.py`**

```python
    suffix = f"_w{args.dt_label}" if args.dt_label else ""
    csv_path = metrics_dir / f"{args.experiment}{suffix}.csv"
    pdf_path = figures_dir / f"{args.experiment}{suffix}.pdf"
```

`plot_e3` отримує стовпець на сценарій:

```python
def plot_e3(table: pd.DataFrame, path: Path) -> None:
    """Абляції: криві recall(N), стовпець на сценарій, лінія на абляцію.

    Сценарії не усереднюються: S1 (об'ємний флуд), S2 (прихований) і S4 (підроблені
    адреси) при тому самому N — це різні експерименти, а S3 взагалі має одне джерело.
    Для абляцій ваг показуємо основний детектор D1, для leave-one-out — його варіанти.
    """
    shown = table[(table["detector"] == "D1") | (table["ablation"] == "leave-one-out")]
    scenarios = sorted(shown["scenario"].unique())
    fig, axes = plt.subplots(1, len(scenarios), figsize=(5 * len(scenarios), 4.5), squeeze=False)
    for ax, scenario in zip(axes[0], scenarios):
        part = shown[shown["scenario"] == scenario]
        for (ablation, detector), group in part.groupby(["ablation", "detector"]):
            curve = group.groupby("n_bots", as_index=False)["recall"].mean()
            label = detector if ablation == "leave-one-out" else ablation
            ax.plot(curve["n_bots"], curve["recall"], marker="o", label=label)
        ax.set_xscale("log")
        ax.set_xlabel("кількість джерел N")
        ax.set_ylabel("recall")
        ax.set_title(f"E3, сценарій {scenario}")
        ax.set_ylim(-0.05, 1.05)
        ax.legend(fontsize=8)
    fig.tight_layout()
    fig.savefig(path)
    plt.close(fig)
```

- [ ] **Крок 9: Запустити тести**

```bash
.venv/bin/pytest -q -W error
```

Очікується: уся збірка проходить без попереджень. Якщо `dpkt.pcap.Writer` не приймає `linktype` —
не підганяти тест, а повідомити: тоді заголовок PCAP у тесті треба писати вручну.

- [ ] **Крок 10: Коміт**

```bash
git add src/specad scripts tests
git commit -m "Параметри в артефактах, незалежні seed-и, дешева інжекція" -m "Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>"
```

---

### Задача 18: решта зауважень рецензії

**Файли:**
- Змінити: `src/specad/spectral.py` (`top_eigenpairs`)
- Змінити: `src/specad/features.py` (один розклад замість двох)
- Змінити: `src/specad/graph.py` (докстрінг про дублікати)
- Змінити: `src/specad/labels.py` (`estimate_tz_offset`: перевірка покриття)
- Змінити: `src/specad/pipeline.py` (перевірка довжини міток, прибрати невикористаний імпорт)
- Змінити: `src/specad/experiments.py` (імпорт на рівні модуля, `cost_table` best-of-3)
- Змінити: `src/specad/__init__.py` (застарілий `__all__`)
- Змінити: `scripts/extract_edges.py` (чисте повідомлення замість трейсбека)
- Змінити: `scripts/compute_features.py` (зсув не потрібен для інжекції)
- Змінити: `pyproject.toml` (`filterwarnings`)
- Тест: `tests/test_spectral.py`, `tests/test_features.py`, `tests/test_labels.py`,
  `tests/test_pipeline.py`, `tests/test_experiments.py`, `tests/test_extract_edges_cli.py`

**Чому.** Дрібні зауваження фінальної рецензії й задачі 17, кожне з власною причиною:

1. `window_features` робив два незалежні розклади `A_bin`: один для λ₁ і v₁, другий для λ₂.
   Тому `lambda1_bin` і λ₁ у `gap_bin` могли відрізнятися на похибку методу, а вартість вікна
   була на третину вищою — і саме вона йде в E4 як «вартість обчислення ознак».
2. `estimate_tz_offset` міг віддати кандидата, у якого розмічене лише одне вікно з піком: відношення
   вийшло б високим, а розмітка — майже порожньою. Тепер кандидати з покриттям, набагато меншим за
   очікуване, відкидаються.
3. Строгість збірки (`-W error`) ніде не була зафіксована: наступний прогін без прапорця її не мав би.
4. `--tz-offset` вимагався навіть для інжекції на дні з назвою з датасету, хоча там зсув не
   використовується.
5. Виняток про не-Ethernet виходив трейсбеком замість повідомлення.
6. `cost_table` міряв одне необігріте виконання на вікно, а число подається в роботі як вартість.
7. `compute_feature_table` не перевіряв довжину масиву міток: розбіжність давала б `IndexError`
   десь у середині циклу або тихе зсунення.
8. Дрібний мотлох: застарілий `__all__`, невикористаний імпорт `Iterable`, імпорт
   `choose_start_windows` усередині функції, недокументоване сумування дублікатів ваг.

- [ ] **Крок 1: Написати тести, що падають**

Додати в `tests/test_spectral.py`:

```python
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
```

Додати в `tests/test_features.py`:

```python
def test_lambda1_and_gap_come_from_the_same_decomposition():
    f = window_features(star_edges(300))
    # gap = λ₁ − λ₂, а λ₂ зірки дорівнює нулю, тож обидва числа мусять збігатися точно
    assert f["gap_bin"] == f["lambda1_bin"]
```

Додати в `tests/test_labels.py`:

```python
def test_estimate_tz_offset_rejects_a_candidate_with_almost_no_coverage():
    from specad.labels import estimate_tz_offset

    # інтервал на 20 хвилин при вікні 30 с мусить покривати близько 40 вікон; кандидат,
    # у якого розмічене одне вікно з піком, не може перемогти лише через високе відношення
    true_offset = -3.0
    intervals = (AttackInterval("test", "2017-07-05 10:00", "2017-07-05 10:20", VICTIM),)
    n = 200
    base = ts_of("2017-07-05 09:30", true_offset)
    windows = pd.DataFrame(
        {
            "window_id": np.arange(n, dtype=np.int32),
            "win_start_ts": base + DT * np.arange(n),
            "packets": np.full(n, 10, dtype=np.int64),
        }
    )
    attacked = (windows["win_start_ts"] >= ts_of("2017-07-05 10:00", true_offset)) & (
        windows["win_start_ts"] < ts_of("2017-07-05 10:20", true_offset)
    )
    v, other = ip_to_int(VICTIM), ip_to_int("10.0.0.9")
    edges = pd.DataFrame(
        {
            "window_id": windows["window_id"].to_numpy(),
            "ip_a": np.full(n, min(v, other), dtype=np.uint32),
            "ip_b": np.full(n, max(v, other), dtype=np.uint32),
            "packets": np.where(attacked, 5000, 10).astype(np.int32),
        }
    )
    best, scan = estimate_tz_offset(edges, windows, intervals, dt=DT)
    assert np.isclose(best, true_offset)
    # кандидати з майже нульовим покриттям узагалі не розглядаються
    assert (scan.loc[scan["ratio"] > 0, "labelled_windows"] >= 20).all()
```

Додати в `tests/test_pipeline.py`:

```python
def test_label_length_mismatch_is_rejected():
    edges, windows = background(5)
    with pytest.raises(ValueError, match="міток"):
        compute_feature_table(edges, windows, labels=np.zeros(3, dtype=np.int8))


def test_victim_top3_is_stored_as_a_list_column(tmp_path):
    edges, windows = background(3)
    path = tmp_path / "f.parquet"
    compute_feature_table(edges, windows).to_parquet(path, index=False)
    import pyarrow.parquet as pq

    field = pq.read_schema(path).field("victim_top3")
    assert str(field.type) == "list<element: int64>"
```

(і `import pytest` до імпортів файлу, якщо його там ще немає)

Додати в `tests/test_experiments.py`:

```python
def test_cost_table_takes_the_best_of_several_runs():
    edges, _ = background(5)
    table = cost_table(edges, weight="log", repeats=3)
    assert len(table) == 5
    assert (table["seconds"] > 0).all()
    # найкраще з трьох не може бути гіршим за одне необігріте вимірювання
    assert table["seconds"].max() < 1.0
```

Додати в `tests/test_extract_edges_cli.py`:

```python
def test_non_ethernet_capture_fails_with_a_clear_message(tmp_path):
    pcap = tmp_path / "raw.pcap"
    with open(pcap, "wb") as fh:
        writer = dpkt.pcap.Writer(fh, linktype=dpkt.pcap.DLT_RAW)
        writer.writepkt(b"\x45\x00\x00\x14" + b"\x00" * 16, ts=1.0)
    out = tmp_path / "data"
    proc = run_cli("--pcap", str(pcap), "--day", "d", "--out-dir", str(out))
    assert proc.returncode != 0
    assert "Ethernet" in proc.stderr
    assert "Traceback" not in proc.stderr
```

(і `import dpkt` до імпортів файлу)

- [ ] **Крок 2: Запустити тести, переконатися, що падають**

```bash
.venv/bin/pytest -q
```

Очікується: `ImportError` для `top_eigenpairs`, нерівність λ₁ і gap, `TypeError` про `repeats`,
відсутні винятки в тестах міток і довжини, трейсбек у виводі CLI.

- [ ] **Крок 3: Додати `top_eigenpairs` у `src/specad/spectral.py`**

```python
def top_eigenpairs(A: sp.spmatrix, k: int = 2) -> tuple[np.ndarray, np.ndarray]:
    """k найбільших власних значень і відповідні вектори, значення за спаданням.

    Один розклад замість двох: інакше λ₁ окремо і λ₁ усередині спектрального проміжку
    приходять із різних викликів і можуть відрізнятися на похибку методу, а вартість
    обчислення вікна зростає на третину.
    """
    n = A.shape[0]
    if n == 0:
        return np.zeros(k), np.zeros((0, k))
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
```

- [ ] **Крок 4: Один розклад у `src/specad/features.py`**

У `window_features` замінити два виклики:

```python
    vals, vecs = spectral.top_eigenpairs(A_bin, k=2)
    lam1_bin = float(vals[0])
    v1 = vecs[:, 0] if A_bin.shape[0] else np.zeros(0)
```

а поля словника стають:

```python
        "lambda1_bin": lam1_bin,
        "lambda1_w": float(spectral.top_eigenvalues(A_w, k=1)[0]),
        "gap_bin": float(vals[0] - vals[1]),
```

- [ ] **Крок 5: Докстрінг про дублікати в `src/specad/graph.py`**

До докстрінга `build_adjacency` додати абзац:

```
    Контракт даних не допускає двох рядків на ту саму пару, але якщо вони трапляться,
    ваги `log` і `raw` складуться (log(1+p₁)+log(1+p₂), а не log(1+p₁+p₂)), а `bin`
    лишиться одиницею. Окремої перевірки тут немає: вона коштувала б групування на
    кожному вікні, а джерело рядків — етап 1, який видає по одному рядку на пару.
```

- [ ] **Крок 6: Перевірка покриття в `estimate_tz_offset` (`src/specad/labels.py`)**

Перед циклом по кандидатах:

```python
    # очікуване покриття: сумарна тривалість інтервалів, поділена на довжину вікна.
    # Кандидат, у якого розмічене одне-два вікна з піком, дасть високе відношення на
    # майже порожній розмітці, тому такі кандидати не розглядаємо
    span = sum(
        _to_unix(iv.end, 0.0) - _to_unix(iv.start, 0.0) for iv in intervals
    )
    min_labelled = max(1, int(0.5 * span / dt))
```

а обчислення відношення — з додатковою умовою:

```python
        ratio = (
            float(inside.mean() / outside.mean())
            if inside.size >= min_labelled and outside.size and outside.mean() > 0
            else 0.0
        )
```

- [ ] **Крок 7: Перевірка довжини міток у `src/specad/pipeline.py`**

На початку `compute_feature_table`:

```python
    if labels is not None and len(labels) != len(windows):
        raise ValueError(
            f"довжина масиву міток ({len(labels)}) не дорівнює кількості вікон ({len(windows)})"
        )
```

Там само прибрати невикористаний імпорт `Iterable`.

- [ ] **Крок 8: `cost_table` best-of-N у `src/specad/experiments.py`**

```python
def cost_table(edges: pd.DataFrame, weight: str = "log", repeats: int = 3) -> pd.DataFrame:
    """E4: час обчислення ознак одного вікна залежно від його розміру.

    Беремо найкраще з repeats вимірювань після одного обігрівального: одиничне необігріте
    виконання містить витрати на перший дотик до даних, а число подається в роботі як
    вартість вікна.
    """
    rows: list[dict] = []
    for wid, group in edges.groupby("window_id"):
        feats = window_features(group, weight=weight)  # обігрів
        best = float("inf")
        for _ in range(repeats):
            started = time.perf_counter()
            window_features(group, weight=weight)
            best = min(best, time.perf_counter() - started)
        rows.append(
            {
                "window_id": int(wid),
                "n_nodes": feats["n_nodes"],
                "n_edges": feats["n_edges"],
                "seconds": best,
            }
        )
    return pd.DataFrame(rows)
```

Імпорт `choose_start_windows` переноситься з тіла `sensitivity_table` до імпортів модуля:

```python
from .injection import choose_start_windows, config_for
```

- [ ] **Крок 9: Дрібниці в решті файлів**

`src/specad/__init__.py`:

```python
"""Виявлення DDoS/DoS-аномалій спектральними методами теорії графів."""
```

(рядок `__all__` прибрати: він перелічував лише один модуль із дванадцяти)

`scripts/extract_edges.py` — чисте повідомлення замість трейсбека: обгорнути обробку

```python
    try:
        first = next(records)
    except StopIteration:
        raise SystemExit("у файлі немає IPv4-пакетів")
    except ValueError as exc:
        raise SystemExit(str(exc))
```

`scripts/compute_features.py` — зсув не потрібен для інжекції:

```python
    if args.day in CICIDS2017 and not args.inject and args.tz_offset is None:
        ap.error(
            "--tz-offset обов'язковий разом із --day: зсув вимірюють "
            "(scripts/check_timezone.py), а не вгадують"
        )
```

`pyproject.toml`:

```toml
[tool.pytest.ini_options]
testpaths = ["tests"]
filterwarnings = ["error"]
```

- [ ] **Крок 10: Запустити тести**

```bash
.venv/bin/pytest -q
```

Очікується: уся збірка проходить (прапорець `-W error` більше не потрібен, бо строгість тепер у
`pyproject.toml`).

- [ ] **Крок 11: Коміт**

```bash
git add src/specad scripts tests pyproject.toml
git commit -m "Закрито дрібні зауваження фінальної рецензії" -m "Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>"
```

---

### Задача 19: N* у правильних одиницях і порівняння при рівному FPR

**Файли:**
- Змінити: `src/specad/detectors.py` (`required_raw_z`)
- Змінити: `src/specad/experiments.py` (k з формули EWMA, μ̂/σ̂ з навчальної частини, `fpr_all_windows`)
- Змінити: `src/specad/injection.py` (`bot_ips` не зациклюється)
- Змінити: `scripts/run_experiments.py` (панелі лише для наявних умов, FPR у легенді, сітка S4)
- Змінити: `docs/superpowers/specs/2026-10-11-spectral-ddos-design.md` (формулювання Т4 і §4.4)
- Тест: `tests/test_detectors.py`, `tests/test_experiments.py`, `tests/test_injection.py`,
  `tests/test_run_experiments_cli.py`

**Чому.** Перевірка виправлень знайшла, що попередній «виправлений» k сам був неправильний.

1. **Одиниці k.** Оцінка D1 — це `ewma(max|z|, α)`, тож поріг виражений у згладжених одиницях.
   Взяти його як k означає порівнювати теоретичний і емпіричний пороги в різних системах:
   заміри дали ефективний k у 1.4–2.1 раза більший за поріг, тобто ту саму величину помилки,
   яку виправлення мало прибрати. Для EWMA потрібне z рахується точно: серія з d однакових вікон
   дає s_d = z·(1−(1−α)^d) + s₀·(1−α)^d, звідки z = (поріг − s₀·(1−α)^d)/(1−(1−α)^d). Це достатня
   умова (гарантоване перетинання), і в тексті роботи її треба назвати саме так: завдяки шуму фону
   частина атак виявляється й нижче N*.
2. **μ̂ і σ̂ бралися з усього дня**, хоча детектор навчається на перших 60 %. Тепер із тієї ж частини.
3. **N\* не має сенсу для урізаних наборів ознак** (leave-one-out у E3), де спектрального детектора
   в повному складі немає: там колонка стає NaN, а не підставляє константу 3.0.
4. **Порівняння йшло при нерівному фактичному FPR.** Колонка `fpr` рахувалася по всьому
   інжектованому дню (включно з хвостами EWMA після атак), і саме вона стояла поряд із recall.
   Тепер вона називається `fpr_all_windows`, головною є `fpr_heldout` із відкладеної частини, і
   фактичний FPR підписаний у легенді рисунка — читач бачить, при якому FPR порівнюються recall-и.
5. **Рисунок E1 будував 4×4 сітку з 12 порожніх панелей**, бо кожен сценарій має власну типову
   інтенсивність. Тепер панелі створюються лише для тих пар (сценарій, інтенсивність), які справді
   є в таблиці.
6. **Сітка S4 не доходила до 5000 джерел**, як вимагає специфікація, а `bot_ips` при вичерпанні
   діапазону 198.18.0.0/15 зациклювався б замість помилки.

**Інтерфейси:**
- Віддає: `detectors.required_raw_z(threshold, baseline, alpha, duration) -> float`; колонки
  `k_effective`, `n_star` (NaN для неспектральних наборів), `fpr_heldout`, `fpr_all_windows`.

- [ ] **Крок 1: Написати тести, що падають**

Додати в `tests/test_detectors.py`:

```python
def test_required_raw_z_follows_the_ewma_recursion():
    from specad.detectors import required_raw_z

    # одне вікно: s₁ = α·z + (1−α)·s₀, тож z = (поріг − (1−α)s₀)/α
    assert np.isclose(required_raw_z(2.0, baseline=1.0, alpha=0.3, duration=1), (2.0 - 0.7) / 0.3)
    # довша атака вимагає меншого z: згладжування встигає піднятися
    longer = required_raw_z(2.0, baseline=1.0, alpha=0.3, duration=3)
    assert longer < required_raw_z(2.0, baseline=1.0, alpha=0.3, duration=1)
    # і сходиться до самого порога при довгій атаці
    assert np.isclose(required_raw_z(2.0, baseline=1.0, alpha=0.3, duration=100), 2.0, rtol=1e-6)


def test_required_raw_z_is_verified_against_the_detector_itself():
    # пряма перевірка: сплеск саме такої величини перетинає поріг, а трохи менший — ні
    from specad.detectors import required_raw_z

    rng = np.random.default_rng(0)
    X = np.column_stack([rng.normal(10.0, 1.0, 400), rng.normal(0.5, 0.05, 400)])
    det = RobustZDetector(alpha=0.3).fit(X)
    scores = det.score(X)
    baseline = float(np.median(scores))
    threshold = choose_threshold(scores, 0.01)
    need = required_raw_z(threshold, baseline, det.alpha, duration=1)

    def peak_with(z: float) -> float:
        probe = X.copy()
        probe[200, 0] = det.center_[0] + z * det.scale_[0]
        return float(det.score(probe)[200])

    assert peak_with(need * 1.05) > threshold
    assert peak_with(need * 0.80) < threshold
```

Додати в `tests/test_experiments.py`:

```python
def test_n_star_uses_the_ewma_corrected_k_and_the_training_slice():
    from specad.detectors import required_raw_z

    edges, windows = background(60)
    table = sensitivity_table(
        edges, windows, scenarios=("S1",), n_bots_grid=(50,), victim=VICTIM,
        n_positions=3, weight="log", seeds=(0,),
    )
    clean = compute_feature_table(edges, windows)
    det, threshold = calibrate(clean, DETECTOR_SPECS[0])
    scores = det.score(clean[list(DETECTOR_SPECS[0].columns)].to_numpy(dtype=np.float64))
    train, _, _ = time_split(len(clean))
    expected_k = required_raw_z(
        threshold, float(np.median(scores[train])), det.alpha, duration=1
    )
    assert np.isclose(table["k_effective"].iloc[0], expected_k)
    # N* рахується з робастних оцінок саме навчальної частини
    expected_star = detectability_threshold(
        clean["lambda1_bin"].to_numpy()[train],
        victim_degree=float(table["victim_degree"].iloc[0]),
        k=expected_k,
    )
    assert np.isclose(table["n_star"].iloc[0], expected_star)


def test_n_star_is_undefined_for_truncated_feature_sets():
    edges, windows = background(40)
    table = sensitivity_table(
        edges, windows, scenarios=("S1",), n_bots_grid=(50,), victim=VICTIM,
        n_positions=3, seeds=(0,), specs=tuple(leave_one_out_specs(DETECTOR_SPECS[0])),
    )
    # без повного спектрального набору теоретичний поріг не визначений
    assert table["n_star"].isna().all()
    assert table["k_effective"].isna().all()


def test_held_out_fpr_differs_from_the_all_window_rate_on_drifting_data():
    # на сталій фікстурі обидві частки нульові, тож перевіряти треба на дрейфі
    rng = np.random.default_rng(5)
    n = 600
    drift = np.linspace(0.0, 3.0, n)
    features = normal_features(n)
    for column in SPECTRAL_COLUMNS:
        features[column] = features[column].to_numpy() + drift
    spec = DETECTOR_SPECS[0]
    det, thr = calibrate(features, spec, fpr_target=0.01)
    metrics = evaluate_on(features, spec, det, thr)
    _, _, held = time_split(n)
    scores = det.score(features[list(spec.columns)].to_numpy(dtype=np.float64))
    heldout = float(alarms(scores[held], thr).mean())
    assert "fpr" not in metrics  # колонка перейменована, щоб її не читали як головну
    assert metrics["fpr_all_windows"] < heldout
```

Додати в `tests/test_injection.py`:

```python
def test_bot_ips_refuses_instead_of_looping_forever():
    # діапазон 198.18.0.0/15 має 131072 адреси; запит понад це мусить дати помилку,
    # а не нескінченний цикл
    with pytest.raises(ValueError, match="діапазон"):
        bot_ips(200_000, seed=0, exclude=set())
```

Додати в `tests/test_run_experiments_cli.py`:

```python
def test_e1_figure_has_no_empty_panels(tmp_path):
    # кожен сценарій має власну типову інтенсивність, тож сітка «сценарії × інтенсивності»
    # була б майже порожньою
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    edges_path, windows_path = prepare(tmp_path)
    cmd = [
        sys.executable, str(Path("scripts/run_experiments.py")),
        "--experiment", "E1",
        "--edges", str(edges_path), "--windows", str(windows_path),
        "--victim", "192.168.10.50",
        "--scenarios", "S1,S2",
        "--n-bots-grid", "10,100",
        "--positions", "3", "--seeds", "0", "--dt-label", "30",
        "--metrics-dir", str(tmp_path / "metrics"),
        "--figures-dir", str(tmp_path / "figures"),
    ]
    assert subprocess.run(cmd, capture_output=True, text=True).returncode == 0
    table = pd.read_csv(tmp_path / "metrics" / "E1_w30.csv")
    conditions = table.groupby(["scenario", "volume_ratio"]).ngroups
    assert conditions == 2  # два сценарії зі своїми типовими інтенсивностями
    assert plt.get_fignums() == []
```

- [ ] **Крок 2: Запустити тести, переконатися, що падають**

```bash
.venv/bin/pytest tests/test_detectors.py tests/test_experiments.py tests/test_injection.py -q
```

Очікується: `ImportError` для `required_raw_z`, `KeyError: 'k_effective'`, наявна колонка `fpr`
і відсутній виняток у тесті `bot_ips`.

- [ ] **Крок 3: Додати `required_raw_z` у `src/specad/detectors.py`**

```python
def required_raw_z(threshold: float, baseline: float, alpha: float, duration: int) -> float:
    """Яким мусить бути незгладжений max |z| атаки, щоб EWMA перетнув поріг за duration вікон.

    Оцінка RobustZDetector — це EWMA(max |z|), тому його поріг виражений у згладжених
    одиницях, а не в одиницях самого z. Для серії з duration однакових вікон рекурсія дає
    s_d = z·(1 − (1 − α)^d) + s₀·(1 − α)^d, звідки й береться потрібне z.

    Це достатня умова: вона гарантує перетинання. Завдяки шуму фону частина атак
    виявляється й за меншого z, тому емпірична крива recall лежить лівіше за N*.
    """
    decay = (1.0 - alpha) ** max(int(duration), 1)
    gain = 1.0 - decay
    if gain <= 0.0:
        return float("inf")
    return float((threshold - baseline * decay) / gain)
```

- [ ] **Крок 4: Оновити `sensitivity_table` у `src/specad/experiments.py`**

Після калібрування додати базову лінію оцінок і прибрати попереднє обчислення `k`/`n_star`
(тепер вони залежать від тривалості атаки, тож рахуються в циклі):

```python
    train, _, held_out = time_split(len(clean))
    heldout_fpr: dict[str, float] = {}
    for name, (spec, det, thr) in calibrated.items():
        scores = det.score(clean[list(spec.columns)].to_numpy(dtype=np.float64))
        heldout_fpr[name] = float(alarms(scores[held_out], thr).mean())

    spectral = [
        spec
        for spec in specs
        if spec.kind == "robust_z" and tuple(spec.columns) == tuple(SPECTRAL_COLUMNS)
    ]
    if spectral:
        spec_d1, det_d1, thr_d1 = calibrated[spectral[0].name]
        d1_scores = det_d1.score(clean[list(spec_d1.columns)].to_numpy(dtype=np.float64))
        d1_baseline = float(np.median(d1_scores[train]))
    else:
        det_d1 = thr_d1 = d1_baseline = None
```

а в циклі по конфігураціях, перед перебором детекторів:

```python
                    if det_d1 is not None:
                        k_effective = required_raw_z(
                            thr_d1, d1_baseline, det_d1.alpha, cfg.duration
                        )
                        n_star = detectability_threshold(
                            clean["lambda1_bin"].to_numpy()[train],
                            victim_degree,
                            k=k_effective,
                        )
                    else:
                        k_effective = float("nan")
                        n_star = float("nan")
```

і в рядку результату `"k_from_threshold": k` замінюється на:

```python
                                "k_effective": k_effective,
```

Імпорт доповнюється `required_raw_z` із `.detectors`.

- [ ] **Крок 5: Перейменувати частку хибних тривог у `evaluate_on`**

У `window_metrics` нічого не змінюється, але `evaluate_on` перейменовує поле результату:

```python
    out = window_metrics(y_true[keep], y_pred[keep], scores[keep])
    out["fpr_all_windows"] = out.pop("fpr")
```

з коментарем:

```python
    # «fpr» тут порахований по всьому поданому ряді, включно з хвостами EWMA після атак,
    # тому головною метрикою хибних тривог є fpr_heldout із чистої відкладеної частини
```

- [ ] **Крок 6: `bot_ips` відмовляється замість зациклення (`src/specad/injection.py`)**

На початку функції:

```python
    if n_bots > BOT_NET_SIZE - len(exclude):
        raise ValueError(
            f"потрібно {n_bots} адрес ботів, а діапазон 198.18.0.0/15 дає лише "
            f"{BOT_NET_SIZE - len(exclude)} вільних"
        )
```

- [ ] **Крок 7: Оновити `scripts/run_experiments.py`**

Сітка S4 доходить до 5000 (у `sensitivity_table`, поряд із правилом для S3):

```python
        if scenario == "S3":
            grid = (1,)  # сценарій одного джерела
        elif scenario == "S4":
            grid = tuple(int(x) for x in n_bots_grid) + (5000,)  # специфікація, розділ 5.2
        else:
            grid = tuple(int(x) for x in n_bots_grid)
```

Новий `plot_e1` — панелі лише для наявних умов, фактичний FPR у легенді:

```python
def plot_e1(table: pd.DataFrame, path: Path) -> None:
    """Криві recall(N): по одній панелі на кожну наявну пару (сценарій, інтенсивність).

    Сітка «усі сценарії × усі інтенсивності» була б майже порожньою, бо кожен сценарій має
    власну типову інтенсивність. У легенді стоїть фактична частка хибних тривог на
    відкладеній частині: без неї читач порівнював би recall-и при різних FPR.
    """
    conditions = sorted(table.groupby(["scenario", "volume_ratio"]).groups)
    columns = min(len(conditions), 3) or 1
    rows = (len(conditions) + columns - 1) // columns
    fig, axes = plt.subplots(rows, columns, figsize=(5 * columns, 4 * rows), squeeze=False)
    flat = [ax for row in axes for ax in row]
    for ax, (scenario, ratio) in zip(flat, conditions):
        part = table[(table["scenario"] == scenario) & (table["volume_ratio"] == ratio)]
        for detector in sorted(part["detector"].unique()):
            sub = part[part["detector"] == detector]
            stats = sub.groupby("n_bots")["recall"].agg(["mean", "min", "max"]).sort_index()
            fpr = float(sub["fpr_heldout"].iloc[0])
            ax.plot(stats.index, stats["mean"], marker="o", label=f"{detector} (FPR {fpr:.1%})")
            if sub["seed"].nunique() > 1:
                ax.fill_between(stats.index, stats["min"], stats["max"], alpha=0.15)
        n_star = float(part["n_star"].iloc[0])
        if np.isfinite(n_star) and n_star > 0:
            ax.axvline(n_star, color="gray", linestyle="--", label=f"N* ≈ {n_star:.0f}")
        ax.set_xscale("log")
        ax.set_xlabel("кількість джерел N")
        ax.set_ylabel("recall")
        ax.set_title(f"{scenario}, інтенсивність ×{ratio:g}")
        ax.set_ylim(-0.05, 1.05)
        ax.legend(fontsize=8)
    for ax in flat[len(conditions):]:
        ax.set_axis_off()
    fig.tight_layout()
    fig.savefig(path)
    plt.close(fig)
```

(до імпортів скрипта додається `import numpy as np`)

- [ ] **Крок 8: Виправити формулювання в специфікації**

У розділі 4.6, твердження Т4, абзац про k замінюється на:

```
  k не є довільною константою й не дорівнює порогу детектора: оцінка D1 — це EWMA(max |z|),
  тож поріг виражений у згладжених одиницях. Потрібне незгладжене z рахується з рекурсії
  EWMA: z = (поріг − s₀·(1 − α)^d)/(1 − (1 − α)^d), де s₀ — типова оцінка на фоні, α —
  коефіцієнт згладжування, d — тривалість атаки у вікнах. Це достатня умова, тобто N* дає
  гарантоване виявлення; через шум фону частина атак виявляється й лівіше за N*, і в тексті
  роботи це треба зазначити при порівнянні з емпіричною кривою.
```

У розділі 4.4 речення про однаковий FPR замінюється на:

```
Порогування всіх базових методів — за тією самою процедурою, що й у D1/D2, тож усі методи
налаштовані на один **цільовий** FPR. Фактичні частки хибних тривог різняться й подаються
окремо: `fpr_heldout` на чистій відкладеній частині (головна метрика, вона ж у легенді
рисунка E1) і `fpr_all_windows` на всьому поданому ряді, включно з хвостами згладжування
після атак.
```

- [ ] **Крок 9: Запустити тести**

```bash
.venv/bin/pytest -q
```

Очікується: уся збірка проходить. Якщо `test_required_raw_z_is_verified_against_the_detector_itself`
падає — це означає, що формула не відповідає поведінці самого детектора, і виправляти треба формулу,
а не множники в тесті.

- [ ] **Крок 10: Коміт**

```bash
git add src/specad scripts tests docs
git commit -m "N* у правильних одиницях і фактичний FPR у порівнянні" -m "Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>"
```

---

### Задача 20: захистити виправлення тестами й додати структурний базовий метод

**Файли:**
- Змінити: `src/specad/injection.py` (`inject` делегує спільній логіці)
- Змінити: `src/specad/pipeline.py` (спільний помічник, перевірка скінченності)
- Змінити: `src/specad/features.py`, `src/specad/graph.py` (ознака `max_degree`)
- Змінити: `src/specad/detectors.py` (`STRUCTURE_COLUMNS`), `src/specad/experiments.py` (детектор B3)
- Змінити: `scripts/compute_features.py` (перевірка Δt, реальні пакети на бота)
- Змінити: `docs/superpowers/specs/2026-10-11-spectral-ddos-design.md` (формулювання N*, B3, §7)
- Тест: `tests/test_injection.py`, `tests/test_pipeline.py`, `tests/test_features.py`,
  `tests/test_experiments.py`, `tests/test_run_experiments_cli.py`

**Чому.** Остання порція зауважень перевірки, і одне з них концептуальне.

1. **Виправлення критичного дефекту захищене лише в мертвому коді.** Робочий шлях — це
   `pipeline.inject_many`, а тести оновлення підсумків вікон перевіряють `injection.inject`, якого
   робочий код не викликає. Мутації `inject_many` (прибрати оновлення пакетів, байтів, NaN-ування
   ентропій) лишали всі 157 тестів зеленими. Тепер обидві функції йдуть через спільний помічник, а
   тести перевіряють саме `inject_many`, плюс з'являється перевірка їхньої взаємної рівності.
2. **N\* не є «гарантованим виявленням».** Заміри: при N ≈ N* recall дорівнює 0.62, і лише при
   ≈1.5·N* доходить до 1.0. Формула бере медіанну базову оцінку й медіанний степінь жертви, тож
   приблизно для половини вікон умови гірші за медіанні. Це треба назвати як є: N* — поріг для
   типових (медіанних) умов фону, а не гарантія.
3. **Немає структурного базового методу.** Оскільки √Δ ≤ λ₁ ≤ Δ, найприродніший конкурент
   спектральної ознаки — проста міра розміру графа: кількість вершин, ребер і максимальний степінь.
   Без такого порівняння твердження «спектр дає більше, ніж підрахунок вершин і ребер» не перевірене,
   і рецензент на захисті спитає про це першим. Додається базовий метод B3.
4. **NaN міг би отруїти детектор назавжди:** EWMA переносить NaN уперед, тож одне нескінченне
   значення в матриці ознак зіпсувало б усі подальші оцінки. Зараз у робочих наборах колонок NaN не
   буває (вони тільки в `entropy_src`/`entropy_dst`), але це тримається на домовленості — тепер
   перевіряється явно.
5. **Маска локалізації не захищена:** прибрати з неї умову тривоги — і всі тести зелені.
6. **Записаний Δt не перевірявся проти даних:** файл із вікнами по 60 с, прогнаний із типовим
   `--dt 30`, записував у таблицю `dt = 30.0`. Тепер розбіжність із фактичним кроком вікон — помилка.
7. **Записувалася замовлена інтенсивність, а не досягнута:** при великому N межа «щонайменше один
   пакет на бота» робить різні `volume_ratio` однаковими за фактом. Тепер у таблиці є ще й
   `packets_per_bot`.

- [ ] **Крок 1: Написати тести, що падають**

У `tests/test_injection.py` перенацілити два тести з `inject` на `inject_many` (замінити виклики
`inject(edges_df, windows, cfg, start_window=3, median_packets=100.0)` на
`inject_many(edges_df, windows, cfg, [3])`, яка повертає три значення) і додати:

```python
def test_inject_many_equals_calling_inject_per_position():
    # робочий шлях — inject_many; ця перевірка не дає їм розійтися
    from specad.injection import position_seed
    from specad.pipeline import inject_many

    edges_df = background()
    windows = windows_for(background())
    cfg = config_for("S1", n_bots=15, victim=VICTIM, seed=4)
    many_edges, many_windows, labels = inject_many(edges_df, windows, cfg, [2, 6])

    step_edges, step_windows = edges_df, windows
    for i, start in enumerate([2, 6]):
        step_edges, step_windows = inject(
            step_edges,
            step_windows,
            replace(cfg, seed=position_seed(cfg.seed, i)),
            start_window=start,
            median_packets=100.0,
        )
    pd.testing.assert_frame_equal(many_edges, step_edges)
    pd.testing.assert_frame_equal(many_windows, step_windows)
    assert labels.sum() == 2
```

(до імпортів файлу додається `from dataclasses import replace`)

Додати в `tests/test_features.py`:

```python
def test_max_degree_is_reported_and_bounds_lambda1():
    # √Δ ≤ λ₁ ≤ Δ — саме тому максимальний степінь є природним конкурентом λ₁
    f = window_features(star_edges(120))
    assert f["max_degree"] == 120
    assert np.sqrt(f["max_degree"]) <= f["lambda1_bin"] + 1e-9
    assert f["lambda1_bin"] <= f["max_degree"] + 1e-9
    assert window_features(star_edges(0))["max_degree"] == 0
```

Додати в `tests/test_experiments.py`:

```python
def test_structural_baseline_is_part_of_the_comparison():
    names = [spec.name for spec in DETECTOR_SPECS]
    assert names == ["D1", "D2", "B1", "B2", "B3"]
    structural = next(spec for spec in DETECTOR_SPECS if spec.name == "B3")
    assert structural.columns == ("n_nodes", "n_edges", "max_degree")


def test_non_finite_features_are_rejected_instead_of_poisoning_the_scores():
    # EWMA переносить NaN уперед, тож одне значення зіпсувало б усі подальші оцінки
    features = normal_features(200)
    spec = DETECTOR_SPECS[0]
    det, thr = calibrate(features, spec)
    broken = features.copy()
    broken.loc[50, "lambda1_bin"] = np.nan
    with pytest.raises(ValueError, match="скінченн"):
        evaluate_on(broken, spec, det, thr)


def test_localization_mask_requires_an_alarm():
    # інакше локалізація рахувалася б і у вікнах, які детектор пропустив
    from specad.pipeline import compute_feature_table, inject_many
    from specad.injection import config_for

    edges, windows = background(60)
    clean = compute_feature_table(edges, windows)
    cfg = config_for("S1", n_bots=200, victim=VICTIM)
    attacked_edges, attacked_windows, labels = inject_many(edges, windows, cfg, positions=[40])
    attacked = compute_feature_table(attacked_edges, attacked_windows, labels=labels)
    spec = DETECTOR_SPECS[0]
    det, thr = calibrate(clean, spec)
    detected = evaluate_on(attacked, spec, det, thr, victim=VICTIM)
    assert detected["localized_windows"] == 1
    # з недосяжно високим порогом тривог немає, тож і локалізувати нічого
    missed = evaluate_on(attacked, spec, det, float("inf"), victim=VICTIM)
    assert missed["localized_windows"] == 0
    assert np.isnan(missed["top1_accuracy"])
```

Додати в `tests/test_pipeline.py`:

```python
def test_recorded_window_length_must_match_the_data(tmp_path):
    # файл із вікнами по 60 с, прогнаний із типовим --dt 30, записував би dt = 30.0
    edges, windows = background(6)
    windows["win_start_ts"] = 1000.0 + 60.0 * np.arange(6)
    edges_path, windows_path = tmp_path / "e.parquet", tmp_path / "w.parquet"
    edges.to_parquet(edges_path, index=False)
    windows.to_parquet(windows_path, index=False)
    cmd = [
        sys.executable, str(Path("scripts/compute_features.py")),
        "--edges", str(edges_path), "--windows", str(windows_path),
        "--out", str(tmp_path / "f.parquet"), "--dt", "30",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    assert proc.returncode == 2 and "--dt" in proc.stderr


def test_realized_packets_per_bot_is_recorded(tmp_path):
    edges, windows = background()
    edges_path, windows_path = tmp_path / "e.parquet", tmp_path / "w.parquet"
    out_path = tmp_path / "f.parquet"
    edges.to_parquet(edges_path, index=False)
    windows.to_parquet(windows_path, index=False)
    cmd = [
        sys.executable, str(Path("scripts/compute_features.py")),
        "--edges", str(edges_path), "--windows", str(windows_path), "--out", str(out_path),
        "--inject", "S2", "--n-bots", "500", "--victim", "192.168.10.50",
        "--positions", "2", "--dt", "30",
    ]
    assert subprocess.run(cmd, capture_output=True, text=True).returncode == 0
    table = pd.read_parquet(out_path)
    # 500 ботів при медіані 300 пакетів: бюджет обсягу менший за межу «один пакет на бота»
    assert table["packets_per_bot"].iloc[0] == 1
```

У `tests/test_run_experiments_cli.py` тест E2 оновлюється на п'ять детекторів:

```python
    assert table["detector"].tolist() == ["D1", "D2", "B1", "B2", "B3"]
```

- [ ] **Крок 2: Запустити тести, переконатися, що падають**

```bash
.venv/bin/pytest -q
```

Очікується: `KeyError: 'max_degree'`, список детекторів без B3, відсутні винятки в тестах
скінченності, Δt і маски, `KeyError: 'packets_per_bot'`.

- [ ] **Крок 3: Максимальний степінь у `src/specad/graph.py` і `features.py`**

У `graph.py`:

```python
def max_degree(A: sp.csr_matrix) -> int:
    """Максимальний степінь вершини графа вікна.

    Природний неспектральний конкурент λ₁: для простого графа √Δ ≤ λ₁ ≤ Δ, тож порівняння
    зі спектром без цієї величини було б неповним (базовий метод B3).
    """
    if A.shape[0] == 0:
        return 0
    return int(A.getnnz(axis=1).max())
```

У `features.py` до словника ознак додається рядок після `"n_edges"`:

```python
        "max_degree": max_degree(A_bin),
```

а імпорт стає `from .graph import build_adjacency, max_degree, node_packet_entropy`.

- [ ] **Крок 4: Структурний базовий метод**

У `src/specad/detectors.py`:

```python
STRUCTURE_COLUMNS = ("n_nodes", "n_edges", "max_degree")
"""Базовий метод B3: розмір графа без спектра.

Для простого графа √Δ ≤ λ₁ ≤ Δ, тому максимальний степінь — найприродніший конкурент
спектральної ознаки. Без цього порівняння твердження «спектр дає більше, ніж підрахунок
вершин, ребер і степенів» лишилося б неперевіреним.
"""
```

У `src/specad/experiments.py` до `DETECTOR_SPECS` додається рядок:

```python
    DetectorSpec("B3", STRUCTURE_COLUMNS, "robust_z"),
```

(і `STRUCTURE_COLUMNS` до імпорту з `.detectors`)

- [ ] **Крок 5: Перевірка скінченності в `src/specad/experiments.py`**

Спільний помічник поряд із `evaluate_on`:

```python
def _finite_matrix(features: pd.DataFrame, spec: DetectorSpec) -> np.ndarray:
    """Матриця ознак детектора з перевіркою скінченності.

    EWMA переносить NaN уперед, тож одне нескінченне значення зіпсувало б усі подальші
    оцінки, і збій виглядав би як тиха втрата чутливості, а не як помилка.
    """
    X = features[list(spec.columns)].to_numpy(dtype=np.float64)
    if not np.isfinite(X).all():
        bad = [name for i, name in enumerate(spec.columns) if not np.isfinite(X[:, i]).all()]
        raise ValueError(f"ознаки детектора {spec.name} мусять бути скінченними; не такі: {bad}")
    return X
```

Він використовується і в `calibrate`, і в `evaluate_on` замість прямого `to_numpy`.

- [ ] **Крок 6: Спільна логіка інжекції**

У `src/specad/injection.py` `inject` переписується як обгортка над спільним кроком:

```python
def inject(
    edges: pd.DataFrame,
    windows: pd.DataFrame,
    cfg: InjectionConfig,
    start_window: int,
    median_packets: float,
) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Одна атака в одній позиції: зручна обгортка над тим самим кроком, що й у inject_many.

    Робочий шлях — pipeline.inject_many; ця функція лишається для тестів і ручних перевірок,
    але йде через ту саму логіку, щоб вони не могли розійтися.
    """
    from .pipeline import inject_many

    out_edges, out_windows, _ = inject_many(edges, windows, cfg, [start_window], median_packets)
    return out_edges, out_windows
```

а `pipeline.inject_many` отримує необов'язковий `median_packets`:

```python
def inject_many(
    edges: pd.DataFrame,
    windows: pd.DataFrame,
    cfg: InjectionConfig,
    positions: Sequence[int],
    median_packets: float | None = None,
) -> tuple[pd.DataFrame, pd.DataFrame, np.ndarray]:
```

з першим рядком тіла:

```python
    if median_packets is None:
        median_packets = median_window_packets(windows)
```

Увага: `inject` тепер отримує ботнет за `position_seed(cfg.seed, 0)`, а не за `cfg.seed`. Тести, які
рахували очікуваних ботів через `bot_ips(n, cfg.seed, ...)`, оновлюються на
`bot_ips(n, position_seed(cfg.seed, 0), ...)`.

- [ ] **Крок 7: Перевірки у `scripts/compute_features.py`**

Після читання таблиць:

```python
    # крок вікон у даних мусить відповідати --dt: інакше в таблицю пішов би неправильний
    # розмір вікна, а розмітка реальних атак зсунулася б на межах інтервалів
    if len(windows) > 1:
        step = float(np.median(np.diff(windows["win_start_ts"].to_numpy())))
        if abs(step - args.dt) > 1e-6:
            ap.error(f"--dt {args.dt} не відповідає крокові вікон у даних ({step})")
```

а в метадані інжекції додається фактична кількість пакетів на бота:

```python
        from specad.injection import packets_per_bot as realized_packets

        meta["packets_per_bot"] = realized_packets(cfg, median_window_packets(windows))
```

(`median_window_packets` імпортується з `specad.pipeline`, а `"packets_per_bot": 0` додається до
початкового словника `meta`; до `FEATURE_DTYPES` додається `"packets_per_bot": "int32"`)

- [ ] **Крок 8: Формулювання в специфікації**

У розділі 4.6 речення про достатню умову замінюється на:

```
  Це умова для типових умов фону: і базова оцінка s₀, і степінь жертви d_v беруться медіанними,
  тож приблизно для половини вікон умови гірші. Заміри на синтетичному дні: при N ≈ N* recall
  дорівнює 0.62, а 1.0 досягається приблизно при 1.5·N*. У тексті роботи N* подається саме так —
  як поріг для медіанних умов, а не як гарантія виявлення.
```

У розділі 4.4 додається базовий метод:

```
- **B3:** робастний z-score структурних лічильників вікна (`n_nodes`, `n_edges`, `max_degree`).
  Оскільки для простого графа √Δ ≤ λ₁ ≤ Δ, максимальний степінь — найприродніший конкурент
  спектральної ознаки, і без нього порівняння було б неповним.
```

У розділі 7 перелік колонок таблиці ознак доповнюється: `max_degree`, `dt`, `tz_offset`,
`excluded`, `seed`, `duration`, `positions`, `packets_per_bot`. Там само `lambda1_log`
виправляється на `lambda1_w` (назва в коді), а визначення затримки в розділі 6 уточнюється:
«середня по епізодах, у яких тривога пролунала всередині епізоду; пропущені епізоди не входять у
середнє й рахуються окремо».

- [ ] **Крок 9: Запустити тести**

```bash
.venv/bin/pytest -q
```

Очікується: уся збірка проходить. Якщо `test_inject_many_equals_calling_inject_per_position` падає —
значить, функції справді розійшлися, і це саме та розбіжність, яку тест має ловити.

- [ ] **Крок 10: Коміт**

```bash
git add src/specad scripts tests docs
git commit -m "Тести захищають робочий шлях, додано структурний базовий метод" -m "Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>"
```

---

### Задача 21: доброякісні спалахи як вирішальний експеримент

**Файли:**
- Змінити: `src/specad/injection.py` (`SurgeConfig`, `surge_frame`)
- Змінити: `src/specad/pipeline.py` (`add_benign_surges`)
- Змінити: `src/specad/experiments.py` (`sensitivity_table`: частка хибних тривог на спалахах)
- Змінити: `scripts/run_experiments.py` (`--surges`, рисунок «recall проти хибних тривог»)
- Змінити: `docs/superpowers/specs/2026-10-11-spectral-ddos-design.md` (уточнене твердження новизни)
- Тест: `tests/test_injection.py`, `tests/test_pipeline.py`, `tests/test_experiments.py`,
  `tests/test_run_experiments_cli.py`

**Чому.** Діагностичний замір задачі 20 показав, що на сценарії S2 максимальний степінь сам по собі
дає recall 0.917, λ₁ сама — 0.117, а структурний базовий метод B3 не гірший за спектральний D1 на
будь-якому N. Причина неусувна й випливає з самої теореми Т1: атака-зірка додає жертві N до степеня
лінійно, тоді як λ₁ зростає як √(Δ+N), а √Δ ≤ λ₁ ≤ Δ означає, що для чистої зірки спектральна
ознака не може бути чутливішою за степінь.

Отже сценарії S1–S4 — усі атаки на одну жертву — не можуть показати переваги спектра, бо її там
немає. Справжній зміст спектрального підходу інший: **λ₁ міряє концентрацію, а лічильники міряють
обсяг**. Тому перевага мусить з'являтися не на самій атаці, а на її відрізненні від доброякісного
спалаху трафіку: наплив клієнтів додає стільки ж вершин і ребер, але без концентрації на одній
вершині. Лічильники спрацюють на обох, спектральні ознаки — лише на атаці.

Тому в фон додаються доброякісні спалахи (flash crowd) із міткою 0, і для кожного детектора
міряється не лише recall на атаках, а й частка хибних тривог саме на цих спалахах. Уточнене
твердження, яке після цього можна перевірити: *за однакового recall на атаках спектральні ознаки
дають менше хибних тривог на доброякісних спалахах, ніж лічильники обсягу й степеня*.

Обидва результати придатні для роботи. Якщо спектр виграє — твердження новизни стає точним. Якщо
ні — це чесний негативний результат із математичним поясненням, і він сильніший за неперевірене
припущення.

**Інтерфейси:**
- Віддає: `injection.SurgeConfig(n_clients, n_servers, packets_per_client, bytes_per_packet, seed)`;
  `injection.surge_frame(cfg, wid, win_start_ts, clients, servers) -> pd.DataFrame`;
  `pipeline.add_benign_surges(edges, windows, cfg, positions) -> tuple[pd.DataFrame, pd.DataFrame, np.ndarray]`
  (третє значення — маска вікон зі спалахом); колонку `surge_alarm_rate` у таблиці E1.

- [ ] **Крок 1: Написати тести, що падають**

Додати в `tests/test_injection.py`:

```python
def test_surge_adds_many_nodes_without_concentrating_them():
    # доброякісний спалах мусить додавати обсяг і вершини, але не хаб: саме цим він
    # відрізняється від атаки, і саме це має розрізняти спектр
    from specad.injection import SurgeConfig, surge_frame
    from specad.features import window_features

    cfg = SurgeConfig(n_clients=300, n_servers=30, packets_per_client=4)
    clients = np.array([ip_to_int(f"172.16.{i // 256}.{i % 256}") for i in range(300)], dtype=np.uint32)
    servers = np.array([ip_to_int(f"10.1.0.{i + 1}") for i in range(30)], dtype=np.uint32)
    frame = surge_frame(cfg, wid=0, win_start_ts=1000.0, clients=clients, servers=servers)
    assert len(frame) == 300
    assert (frame["ip_a"] < frame["ip_b"]).all()

    surge = window_features(frame)
    star = window_features(
        pd.DataFrame(
            {
                "ip_a": np.minimum(clients, np.uint32(VICTIM)),
                "ip_b": np.maximum(clients, np.uint32(VICTIM)),
                "packets": np.full(300, 4, dtype=np.int32),
            }
        )
    )
    # однакова кількість ребер, різна концентрація
    assert surge["n_edges"] == star["n_edges"] == 300
    assert surge["max_degree"] < 0.2 * star["max_degree"]
    assert surge["lambda1_bin"] < 0.4 * star["lambda1_bin"]
    assert surge["ipr_v1"] < 0.5 * star["ipr_v1"]
```

Додати в `tests/test_pipeline.py`:

```python
def test_benign_surges_are_added_without_labels():
    from specad.injection import SurgeConfig
    from specad.pipeline import add_benign_surges

    edges, windows = background(20)
    cfg = SurgeConfig(n_clients=100, n_servers=10, packets_per_client=3)
    out_edges, out_windows, surge_mask = add_benign_surges(edges, windows, cfg, positions=[4, 11])
    assert surge_mask.sum() == 2 and surge_mask.dtype == np.bool_
    assert out_windows.loc[4, "packets"] > windows.loc[4, "packets"]
    assert out_windows.loc[5, "packets"] == windows.loc[5, "packets"]
    # спалах не є атакою: мітки лишаються нульовими
    table = compute_feature_table(out_edges, out_windows)
    assert table["label"].sum() == 0
    assert table.loc[4, "n_edges"] > table.loc[5, "n_edges"]
```

Додати в `tests/test_experiments.py`:

```python
def test_sensitivity_table_reports_false_alarms_on_benign_surges():
    edges, windows = background(80)
    table = sensitivity_table(
        edges, windows, scenarios=("S2",), n_bots_grid=(100,), victim=VICTIM,
        n_positions=4, seeds=(0,), n_surges=6,
    )
    assert "surge_alarm_rate" in table.columns
    assert (table["surge_alarm_rate"] >= 0.0).all() and (table["surge_alarm_rate"] <= 1.0).all()
    # спалахи не повинні потрапляти в розмітку атак
    assert "surge_windows" in table.columns and table["surge_windows"].iloc[0] == 6
```

Додати в `tests/test_run_experiments_cli.py`:

```python
def test_e1_reports_benign_surge_false_alarms(tmp_path):
    edges_path, windows_path = prepare(tmp_path)
    cmd = [
        sys.executable, str(Path("scripts/run_experiments.py")),
        "--experiment", "E1",
        "--edges", str(edges_path), "--windows", str(windows_path),
        "--victim", "192.168.10.50",
        "--scenarios", "S2", "--n-bots-grid", "50",
        "--positions", "3", "--seeds", "0", "--surges", "4", "--dt-label", "30",
        "--metrics-dir", str(tmp_path / "metrics"),
        "--figures-dir", str(tmp_path / "figures"),
    ]
    assert subprocess.run(cmd, capture_output=True, text=True).returncode == 0
    table = pd.read_csv(tmp_path / "metrics" / "E1_w30.csv")
    assert table["surge_windows"].unique().tolist() == [4]
    assert (tmp_path / "figures" / "E1_w30.pdf").exists()
    assert (tmp_path / "figures" / "E1_w30_tradeoff.pdf").exists()
```

- [ ] **Крок 2: Запустити тести, переконатися, що падають**

```bash
.venv/bin/pytest -q
```

Очікується: `ImportError` для `SurgeConfig`, `add_benign_surges`, `KeyError: 'surge_alarm_rate'`
і відсутній файл `E1_w30_tradeoff.pdf`.

- [ ] **Крок 3: Додати генератор спалаху в `src/specad/injection.py`**

```python
SURGE_CLIENT_NET = ip_to_int("172.16.0.0")
SURGE_CLIENT_SIZE = 1 << 16
"""Адреси доброякісних клієнтів: 172.16.0.0/16, окремо від діапазону ботів."""


@dataclass(frozen=True)
class SurgeConfig:
    """Доброякісний спалах трафіку: багато клієнтів до багатьох серверів, без хаба."""

    n_clients: int
    n_servers: int
    packets_per_client: int = 3
    bytes_per_packet: int = 500
    seed: int = 0


def surge_frame(
    cfg: SurgeConfig, wid: int, win_start_ts: float, clients: np.ndarray, servers: np.ndarray
) -> pd.DataFrame:
    """Ребра спалаху: кожен клієнт до одного з серверів, по колу.

    Розподіл по серверах рівномірний, тому жодна вершина не стає хабом: спалах додає
    стільки ж вершин і ребер, як атака тієї самої сили, але без концентрації. Саме цю
    різницю й мусять розрізняти спектральні ознаки, на відміну від лічильників обсягу.
    """
    targets = servers[np.arange(len(clients)) % len(servers)]
    a = np.minimum(clients, targets).astype(np.uint32)
    b = np.maximum(clients, targets).astype(np.uint32)
    return pd.DataFrame(
        {
            "window_id": np.full(len(clients), wid, dtype=np.int32),
            "win_start_ts": np.full(len(clients), win_start_ts, dtype=np.float64),
            "ip_a": a,
            "ip_b": b,
            "packets": np.full(len(clients), cfg.packets_per_client, dtype=np.int32),
            "bytes": np.full(
                len(clients), cfg.packets_per_client * cfg.bytes_per_packet, dtype=np.int64
            ),
        }
    )


def surge_addresses(cfg: SurgeConfig, exclude: set[int]) -> tuple[np.ndarray, np.ndarray]:
    """Адреси клієнтів спалаху й серверів, на які він розподіляється."""
    rng = np.random.default_rng(cfg.seed)
    picked: list[int] = []
    seen: set[int] = set()
    while len(picked) < cfg.n_clients + cfg.n_servers:
        batch = SURGE_CLIENT_NET + rng.integers(0, SURGE_CLIENT_SIZE, size=cfg.n_clients)
        for ip in batch.tolist():
            if ip in seen or ip in exclude:
                continue
            seen.add(ip)
            picked.append(ip)
            if len(picked) == cfg.n_clients + cfg.n_servers:
                break
    addresses = np.array(picked, dtype=np.uint32)
    return addresses[: cfg.n_clients], addresses[cfg.n_clients :]
```

- [ ] **Крок 4: Додати `add_benign_surges` у `src/specad/pipeline.py`**

```python
def add_benign_surges(
    edges: pd.DataFrame,
    windows: pd.DataFrame,
    cfg: SurgeConfig,
    positions: Sequence[int],
) -> tuple[pd.DataFrame, pd.DataFrame, np.ndarray]:
    """Доброякісні спалахи у вказаних вікнах: ребра, оновлені підсумки й маска вікон.

    Мітки атак не ставляться: спалах — це нормальний трафік. Маска потрібна, щоб
    порахувати частку хибних тривог саме на цих вікнах — це і є вирішальне порівняння
    спектральних ознак із лічильниками обсягу.
    """
    ts_by_window = windows.set_index("window_id")["win_start_ts"].to_dict()
    id_to_row = {int(w): i for i, w in enumerate(windows["window_id"].tolist())}
    exclude = set(edges["ip_a"].tolist()) | set(edges["ip_b"].tolist())
    out_windows = windows.copy()
    surge_mask = np.zeros(len(windows), dtype=bool)
    frames = [edges]
    for i, start in enumerate(positions):
        cfg_i = replace(cfg, seed=position_seed(cfg.seed, i))
        clients, servers = surge_addresses(cfg_i, exclude)
        exclude |= set(int(ip) for ip in clients) | set(int(ip) for ip in servers)
        wid = int(start)
        if wid not in ts_by_window:
            raise ValueError(f"вікна {wid} немає в таблиці вікон")
        frames.append(surge_frame(cfg_i, wid, ts_by_window[wid], clients, servers))
        row = out_windows.index[id_to_row[wid]]
        added = cfg_i.n_clients * cfg_i.packets_per_client
        out_windows.loc[row, "packets"] += added
        out_windows.loc[row, "bytes"] += added * cfg_i.bytes_per_packet
        out_windows.loc[row, "entropy_src"] = np.nan
        out_windows.loc[row, "entropy_dst"] = np.nan
        surge_mask[id_to_row[wid]] = True

    out_edges = pd.concat(frames, ignore_index=True).sort_values(
        ["window_id", "ip_a", "ip_b"], ignore_index=True
    )
    for row_index in np.flatnonzero(surge_mask):
        wid = int(windows["window_id"].iloc[row_index])
        part = out_edges[out_edges["window_id"] == wid]
        row = out_windows.index[row_index]
        out_windows.loc[row, "n_nodes"] = len(set(part["ip_a"]) | set(part["ip_b"]))
        out_windows.loc[row, "n_edges"] = len(part)
    return out_edges, out_windows, surge_mask
```

Імпорт доповнюється `SurgeConfig`, `surge_addresses`, `surge_frame` із `.injection`.

- [ ] **Крок 5: Частка хибних тривог на спалахах у `sensitivity_table`**

Підпис отримує `n_surges: int = 0` і `surge_clients: int = 0` (0 означає «масштабувати за атакою»),
а перед перебором конфігурацій спалахи додаються до оцінюваного дня:

```python
    surge_mask = np.zeros(len(windows), dtype=bool)
    surge_edges, surge_windows = edges, windows
    if n_surges:
        surge_cfg = SurgeConfig(
            n_clients=surge_clients or max(int(x) for x in n_bots_grid),
            n_servers=max(2, (surge_clients or max(int(x) for x in n_bots_grid)) // 10),
        )
        surge_positions = choose_start_windows(windows, n_surges, 1, 7919)
        surge_edges, surge_windows, surge_mask = add_benign_surges(
            edges, windows, surge_cfg, surge_positions
        )
```

Далі ознаки конфігурацій рахуються від дня зі спалахами (`surge_edges`, `surge_windows`), а чиста
таблиця для калібрування лишається без них — спалахи є нормальним трафіком, але детектор не має
вчитися на них як на типовому фоні:

```python
    clean = compute_feature_table(edges, windows, weight=weight)
    evaluated_clean = compute_feature_table(surge_edges, surge_windows, weight=weight)
```

і в циклі `feature_table_with_injection(evaluated_clean, surge_edges, surge_windows, cfg, positions, weight=weight)`.

У рядок результату додається:

```python
                                "surge_windows": int(surge_mask.sum()),
                                "surge_alarm_rate": _alarm_rate_on(
                                    features, spec, det, thr, surge_mask
                                ),
```

де помічник:

```python
def _alarm_rate_on(
    features: pd.DataFrame, spec: DetectorSpec, detector, threshold: float, mask: np.ndarray
) -> float:
    """Частка тривог на вікнах маски; NaN, якщо маска порожня.

    Оцінки рахуються на всьому ряді (EWMA причинне), і лише потім беруться вікна маски.
    """
    if not mask.any():
        return float("nan")
    scores = detector.score(_finite_matrix(features, spec))
    return float(alarms(scores[mask], threshold).mean())
```

- [ ] **Крок 6: CLI і рисунок компромісу в `scripts/run_experiments.py`**

Новий аргумент:

```python
    ap.add_argument(
        "--surges",
        type=int,
        default=0,
        help="скільком вікнам додати доброякісний спалах (flash crowd) для порівняння "
        "спектральних ознак із лічильниками обсягу",
    )
```

передається як `n_surges=args.surges` у виклики `sensitivity_table`, а після основного рисунка
E1 малюється другий — компроміс:

```python
def plot_tradeoff(table: pd.DataFrame, path: Path) -> None:
    """Recall на атаках проти частки хибних тривог на доброякісних спалахах.

    Це і є вирішальне порівняння: лічильники обсягу й степеня реагують і на атаку, і на
    наплив клієнтів, а спектральні ознаки мусять відрізняти концентрацію від обсягу. Точка
    ближче до лівого верхнього кута краща.
    """
    if "surge_alarm_rate" not in table.columns or table["surge_alarm_rate"].isna().all():
        return
    fig, ax = plt.subplots(figsize=(6, 5))
    for detector in sorted(table["detector"].unique()):
        part = table[table["detector"] == detector]
        stats = part.groupby("n_bots")[["recall", "surge_alarm_rate"]].mean().sort_index()
        ax.plot(stats["surge_alarm_rate"], stats["recall"], marker="o", label=detector)
        for n_bots, row in stats.iterrows():
            ax.annotate(f"N={n_bots}", (row["surge_alarm_rate"], row["recall"]), fontsize=7)
    ax.set_xlabel("хибні тривоги на доброякісних спалахах")
    ax.set_ylabel("recall на атаках")
    ax.set_title("Концентрація проти обсягу")
    ax.set_xlim(-0.05, 1.05)
    ax.set_ylim(-0.05, 1.05)
    ax.legend(fontsize=8)
    fig.tight_layout()
    fig.savefig(path)
    plt.close(fig)
```

викликається після основного:

```python
    if args.experiment == "E1":
        plot_tradeoff(table, figures_dir / f"E1{suffix}_tradeoff.pdf")
```

- [ ] **Крок 7: Уточнити твердження в специфікації**

У розділі 3, перший пункт наукової новизни, замінюється на:

```
  1. набір спектральних ознак вікна, який відрізняє концентрацію взаємодії від її обсягу:
     за однакового recall на атаках він дає меншу частку хибних тривог на доброякісних
     спалахах трафіку, ніж лічильники обсягу й степеня. Саме це твердження перевіряється
     в E1, бо на самій лише атаці-зірці спектральна ознака не може бути чутливішою за
     максимальний степінь: √Δ ≤ λ₁ ≤ Δ, і зірка додає степеню N лінійно, а λ₁ — як √N.
```

У розділі 6, в описі E1, додається:

```
  У фон додаються доброякісні спалахи (flash crowd): багато нових клієнтів до багатьох
  серверів, без концентрації, із міткою 0. Для кожного детектора подається частка хибних
  тривог саме на цих вікнах разом із recall на атаках, і окремий рисунок показує цей
  компроміс. Без такого контролю порівняння зі структурними лічильниками не має сенсу.
```

- [ ] **Крок 8: Запустити тести**

```bash
.venv/bin/pytest -q
```

- [ ] **Крок 9: Коміт**

```bash
git add src/specad scripts tests docs
git commit -m "Доброякісні спалахи як контроль у E1"
```

---

### Задача 22: чесне порівняння — лічильник степеня як окремий базовий метод

**Файли:**
- Змінити: `src/specad/detectors.py` (`DEGREE_COLUMNS`)
- Змінити: `src/specad/experiments.py` (B4, `auc_attack_vs_surge`, розмір спалаху за N)
- Змінити: `src/specad/injection.py` (спалах іде на наявні сервери фону)
- Змінити: `src/specad/pipeline.py` (`add_benign_surges` приймає цілі)
- Змінити: `scripts/run_experiments.py` (`--surge-servers`, `--surge-packets`)
- Змінити: `docs/superpowers/specs/2026-10-11-spectral-ddos-design.md`
- Тест: `tests/test_experiments.py`, `tests/test_injection.py`, `tests/test_pipeline.py`

**Чому.** Заміри задачі 21 дали негативний результат там, де робота його не очікувала, і три
причини, через які порівняння досі нечесне.

1. **Немає окремого лічильника степеня.** B3 змішує `max_degree` з `n_nodes` і `n_edges`, і саме
   через лічильники розміру він провалюється на доброякісних спалахах (хибні тривоги 0.53–1.00).
   Тому твердження «спектр дає менше хибних тривог, ніж лічильники степеня» виглядає доведеним,
   хоча насправді не перевірене: окремий `max_degree` має хибні тривоги 0.03 і recall не гірший за
   спектральні детектори. Додається базовий метод **B4 = (`max_degree`,)**, і подальші твердження
   роботи формулюються проти нього, а не проти B3.
2. **Пороги в детекторів різні**, тож «однаковий recall» не означає «однаковий FPR». Додається
   колонка `auc_attack_vs_surge` — площа під ROC для розрізнення атакованих вікон і вікон зі
   спалахом. Вона не залежить від порога, і саме її треба подавати як головне порівняння.
3. **Спалах був нереалістичний і однакового розміру для всіх N.** Клієнти йшли на свіжі вигадані
   сервери, тож спалах утворював ліс роз'єднаних зірок зі степенем 10 і λ₁ ≈ 3.2 — нижче за фон,
   отже він узагалі не міг збудити жодної концентраційної ознаки. Тепер спалах іде на найбільш
   навантажені сервери фону (саме так виглядає справжній наплив клієнтів), а його розмір
   масштабується разом із кількістю ботів атаки.

**Інтерфейси:**
- Віддає: `detectors.DEGREE_COLUMNS == ("max_degree",)`; `DetectorSpec("B4", DEGREE_COLUMNS, "robust_z")`
  у `DETECTOR_SPECS`; колонку `auc_attack_vs_surge`; `surge_addresses(cfg, exclude, targets=None)`;
  `add_benign_surges(edges, windows, cfg, positions, targets=None)`.

- [ ] **Крок 1: Написати тести, що падають**

Додати в `tests/test_experiments.py`:

```python
def test_degree_counter_is_a_baseline_of_its_own():
    # B3 змішує степінь із розміром графа і провалюється через розмір; твердження роботи
    # мусить порівнюватися з окремим лічильником степеня
    names = [spec.name for spec in DETECTOR_SPECS]
    assert names == ["D1", "D2", "B1", "B2", "B3", "B4"]
    degree = next(spec for spec in DETECTOR_SPECS if spec.name == "B4")
    assert degree.columns == ("max_degree",)


def test_auc_between_attacks_and_surges_is_reported():
    edges, windows = noisy_day(240)
    table = sensitivity_table(
        edges, windows, scenarios=("S2",), n_bots_grid=(80,), victim=VICTIM,
        n_positions=5, seeds=(0,), n_surges=8,
    )
    assert "auc_attack_vs_surge" in table.columns
    values = table["auc_attack_vs_surge"].to_numpy()
    assert np.all((values >= 0.0) & (values <= 1.0))
    # випадкове розрізнення дало б 0.5; концентраційний детектор мусить бути помітно вище
    assert table.set_index("detector")["auc_attack_vs_surge"]["D1"] > 0.6
```

Додати в `tests/test_injection.py`:

```python
def test_surge_can_target_existing_servers():
    # справжній наплив клієнтів іде на наявні сервери, а не на свіжі вигадані адреси:
    # інакше спалах утворює ліс роз'єднаних зірок, якого жодна концентраційна ознака не бачить
    from specad.injection import SurgeConfig, surge_addresses

    cfg = SurgeConfig(n_clients=50, n_servers=3)
    targets = np.array([ip_to_int("10.0.0.7"), ip_to_int("10.0.0.8"), ip_to_int("10.0.0.9")], dtype=np.uint32)
    clients, servers = surge_addresses(cfg, exclude=set(), targets=targets)
    assert len(clients) == 50
    assert set(servers.tolist()) == set(targets.tolist())
    # без targets поведінка попередня: сервери беруться з того ж діапазону, що й клієнти
    _, fresh = surge_addresses(cfg, exclude=set())
    assert not set(fresh.tolist()) & set(targets.tolist())
```

Додати в `tests/test_pipeline.py`:

```python
def test_surge_on_busy_servers_raises_their_degree():
    from specad.injection import SurgeConfig
    from specad.pipeline import add_benign_surges

    edges, windows = background(20)
    busy = np.array([edges["ip_b"].iloc[0]], dtype=np.uint32)
    cfg = SurgeConfig(n_clients=40, n_servers=1)
    out_edges, _, mask = add_benign_surges(edges, windows, cfg, positions=[6], targets=busy)
    part = out_edges[out_edges["window_id"] == 6]
    touching = ((part["ip_a"] == busy[0]) | (part["ip_b"] == busy[0])).sum()
    assert touching >= 40  # спалах сів саме на наявний сервер
    assert mask.sum() == 1
```

(якщо фікстури `noisy_day` ще немає в `tests/test_experiments.py`, вона додається поряд із
`normal_features`: денний фон із випадковими ребрами, щоб MAD не був нульовим)

- [ ] **Крок 2: Запустити тести, переконатися, що падають**

```bash
.venv/bin/pytest tests/test_experiments.py tests/test_injection.py tests/test_pipeline.py -q
```

Очікується: список детекторів без B4, `KeyError: 'auc_attack_vs_surge'`, `TypeError` про
невідомий аргумент `targets`.

- [ ] **Крок 3: Базовий метод B4**

У `src/specad/detectors.py`:

```python
DEGREE_COLUMNS = ("max_degree",)
"""Базовий метод B4: лише максимальний степінь вершини.

Окремо від B3, бо той змішує степінь із розміром графа і провалюється саме через розмір.
Для атаки-зірки це найсильніший неспектральний конкурент: степінь зростає з кількістю
джерел лінійно, а λ₁ — як корінь, тож твердження роботи мусить порівнюватися саме з ним.
"""
```

У `src/specad/experiments.py` до `DETECTOR_SPECS` додається:

```python
    DetectorSpec("B4", DEGREE_COLUMNS, "robust_z"),
```

- [ ] **Крок 4: Площа під ROC для атак проти спалахів**

У `src/specad/experiments.py`:

```python
def _auc_attack_vs_surge(
    features: pd.DataFrame,
    spec: DetectorSpec,
    detector,
    attacked: np.ndarray,
    surge: np.ndarray,
) -> float:
    """ROC-AUC розрізнення атакованих вікон і вікон зі спалахом; NaN, якщо однієї групи немає.

    Не залежить від порога, тому саме це порівняння чесне: фактичні FPR детекторів різні,
    і «однаковий recall» у них не означає однакових умов.
    """
    if not attacked.any() or not surge.any():
        return float("nan")
    scores = detector.score(_finite_matrix(features, spec))
    pick = attacked | surge
    return float(roc_auc_score(attacked[pick].astype(int), scores[pick]))
```

(імпорт `from sklearn.metrics import roc_auc_score` на рівні модуля)

у рядок результату додається:

```python
                                "auc_attack_vs_surge": _auc_attack_vs_surge(
                                    features, spec, det, labels.astype(bool), surge_mask
                                ),
```

де `labels` — маска атакованих вікон конфігурації (її повертає `inject_many` через
`feature_table_with_injection`; якщо її там немає, беремо `features["label"].to_numpy().astype(bool)`).

- [ ] **Крок 5: Спалах на наявні сервери**

У `src/specad/injection.py` підпис і кінець `surge_addresses`:

```python
def surge_addresses(
    cfg: SurgeConfig, exclude: set[int], targets: np.ndarray | None = None
) -> tuple[np.ndarray, np.ndarray]:
    """Адреси клієнтів спалаху й серверів, на які він розподіляється.

    targets задає наявні сервери фону: справжній наплив клієнтів іде саме на них, і лише
    тоді спалах підіймає степінь наявної вершини. Без targets сервери беруться з того ж
    діапазону, що й клієнти, і спалах утворює ліс роз'єднаних зірок — такий спалах не
    збуджує жодної концентраційної ознаки, тож як контроль він надто слабкий.
    """
```

У тілі: якщо `targets` задано, потрібно лише `cfg.n_clients` адрес, а сервери беруться
`targets[: cfg.n_servers]`; інакше поведінка попередня.

У `src/specad/pipeline.py` `add_benign_surges` отримує `targets: np.ndarray | None = None` і передає
його в `surge_addresses`.

- [ ] **Крок 6: Розмір спалаху за кількістю ботів і цілі з фону**

У `sensitivity_table` спалахи створюються для кожного значення сітки окремо, а цілями стають
найнавантаженіші вершини фону:

```python
    def busiest_nodes(count: int) -> np.ndarray:
        degrees = pd.concat([edges["ip_a"], edges["ip_b"]]).value_counts()
        return degrees.index.to_numpy()[:count].astype(np.uint32)
```

і далі, замість одного спалаху на всю таблицю, спалах будується в циклі по `n_bots` разом із
конфігурацією атаки (той самий масштаб: `n_clients=n_bots`, `n_servers=max(1, n_bots // 20)`).

- [ ] **Крок 7: CLI**

```python
    ap.add_argument("--surge-servers", type=int, default=0, help="скільки серверів фону приймають спалах (0 — n_bots // 20)")
    ap.add_argument("--surge-packets", type=int, default=3, help="пакетів на клієнта у спалаху")
```

передаються в `sensitivity_table` як `surge_servers=args.surge_servers`, `surge_packets=args.surge_packets`.

- [ ] **Крок 8: Специфікація**

У розділі 4.4 додається:

```
- **B4:** робастний z-score максимального степеня вершини. Для атаки-зірки це найсильніший
  неспектральний конкурент: степінь зростає з кількістю джерел лінійно, а λ₁ — як корінь
  (√Δ ≤ λ₁ ≤ Δ). Твердження роботи порівнюються саме з B4, бо B3 змішує степінь із розміром
  графа і провалюється через розмір.
```

У розділі 6 опис E1 доповнюється:

```
  Головним порівнянням є `auc_attack_vs_surge` — площа під ROC для розрізнення атакованих вікон
  і вікон із доброякісним спалахом. Вона не залежить від порога, тоді як фактичні частки хибних
  тривог у детекторів різні, і порівнювати recall «за однакового FPR» без цього не можна.
```

- [ ] **Крок 9: Запустити тести**

```bash
.venv/bin/pytest -q
```

- [ ] **Крок 10: Коміт**

```bash
git add src/specad scripts tests docs
git commit -m "Лічильник степеня як окремий базовий метод і AUC як головне порівняння"
```

---

### Задача 23: сценарій S5 — скоординована структура, якої степінь не бачить

**Файли:**
- Змінити: `src/specad/injection.py` (`BlockConfig`, `block_frame`, `block_addresses`)
- Змінити: `src/specad/pipeline.py` (`add_coordinated_blocks`)
- Змінити: `src/specad/experiments.py` (сценарій S5 у `sensitivity_table`)
- Змінити: `scripts/run_experiments.py` (`--block-sides`)
- Змінити: `docs/superpowers/specs/2026-10-11-spectral-ddos-design.md` (сценарій S5, твердження новизни)
- Тест: `tests/test_injection.py`, `tests/test_pipeline.py`, `tests/test_experiments.py`

**Чому.** Задачі 21 і 22 довели негативний результат: на атаках-зірках спектральні ознаки не дають
нічого понад окремий лічильник максимального степеня (парна різниця AUC у межах 0.003 від нуля при
N ≥ 40). Це не недоробка, а наслідок теореми Т1: √Δ ≤ λ₁ ≤ Δ, і зірка додає степеню N лінійно, а
λ₁ — як √N. Отже на одновершинній формі спектр не може виграти в принципі.

Але розвідувальний замір задачі 21 показав форму, де все навпаки. Щільний двочастковий блок
k джерел × k цілей (внутрішня сітка ботнету або атака «кожне джерело по кожній цілі») має степінь
кожної вершини рівно k. Якщо k менше за фоновий максимальний степінь, **лічильник степеня не бачить
нічого** — у замірі recall 0.02. Водночас λ₁ повного двочасткового графа K(k,k) дорівнює k, а фоновий
λ₁ визначається хабом із листками й становить лише ≈√Δ. У замірі фон мав степінь 32 і λ₁ 6.45, тож
блок із k = 12 піднімав λ₁ удвічі, і спектральний детектор давав recall 1.0.

Різниця суті: **λ₁ міряє щільність, а степінь — розгалуженість.** Саме це й робить спектральний
підхід потрібним, і саме це твердження робота може захистити.

Сценарій реалістичний в обох прочитаннях: скоординована група заражених хостів, що спілкуються між
собою (C&C-мережа), і «ковровий» DDoS, коли кожен бот бʼє по кожній адресі підмережі. Обидві форми
не мають одної жертви, тому локалізація жертви для S5 не визначена — у рядках таблиці поля
локалізації лишаються NaN, і це правильно.

**Інтерфейси:**
- Віддає: `injection.BlockConfig(n_sources, n_targets, packets_per_edge, bytes_per_packet, seed)`;
  `injection.block_frame(cfg, wid, win_start_ts, sources, targets)`;
  `injection.block_addresses(cfg, exclude)`;
  `pipeline.add_coordinated_blocks(edges, windows, cfg, positions) -> tuple[pd.DataFrame, pd.DataFrame, np.ndarray]`;
  сценарій `"S5"` у `sensitivity_table` із сіткою `block_sides` і колонкою `block_side`.

- [ ] **Крок 1: Написати тести, що падають**

Додати в `tests/test_injection.py`:

```python
def test_block_is_dense_but_not_branched():
    # у цьому й суть сценарію: степінь кожної вершини лише k, а λ₁ повного
    # двочасткового графа K(k,k) дорівнює k — тож спектр бачить те, чого не бачить степінь
    from specad.features import window_features
    from specad.injection import BlockConfig, block_addresses, block_frame
    from tests.test_features import star_edges

    k = 12
    cfg = BlockConfig(n_sources=k, n_targets=k)
    sources, targets = block_addresses(cfg, exclude=set())
    frame = block_frame(cfg, wid=0, win_start_ts=1000.0, sources=sources, targets=targets)
    assert len(frame) == k * k
    assert (frame["ip_a"] < frame["ip_b"]).all()

    f = window_features(frame)
    assert f["n_nodes"] == 2 * k
    assert f["max_degree"] == k
    assert np.isclose(f["lambda1_bin"], k, rtol=1e-6)
    # порівняння за кількістю вершин, а не ребер: зірка з тією самою кількістю вершин має
    # удвічі більший степінь, але втричі меншу λ₁ — рівно те, що й розрізняє два методи.
    # (За однакової кількості ребер λ₁ збіглися б: зірка з k² ребер теж має λ₁ = k.)
    star = window_features(star_edges(2 * k - 1))
    assert star["n_nodes"] == 2 * k
    assert star["max_degree"] == 2 * k - 1 > f["max_degree"]
    assert star["lambda1_bin"] < 0.5 * f["lambda1_bin"]
```

Додати в `tests/test_pipeline.py`:

```python
def test_coordinated_blocks_are_labelled_as_attacks():
    from specad.injection import BlockConfig
    from specad.pipeline import add_coordinated_blocks

    edges, windows = background(20)
    cfg = BlockConfig(n_sources=8, n_targets=8)
    out_edges, out_windows, labels = add_coordinated_blocks(edges, windows, cfg, positions=[5, 12])
    assert labels.sum() == 2 and labels.dtype == np.int8
    assert out_windows.loc[5, "n_edges"] == windows.loc[5, "n_edges"] + 64
    table = compute_feature_table(out_edges, out_windows, labels=labels)
    assert table.loc[5, "lambda1_bin"] > 3 * table.loc[6, "lambda1_bin"]
    assert table.loc[5, "max_degree"] == 8
```

Додати в `tests/test_experiments.py`:

```python
def test_spectral_detector_beats_the_degree_counter_on_coordinated_blocks():
    # це і є твердження роботи у вигляді перевірки: на щільному блоці, степінь якого нижчий
    # за фоновий, лічильник степеня сліпий, а спектральний детектор — ні.
    # Якщо цей тест падає, твердження не захищається, і це результат, а не дефект тесту.
    edges, windows = noisy_day(400)
    table = sensitivity_table(
        edges, windows, scenarios=("S5",), block_sides=(12,), n_bots_grid=(12,),
        victim=VICTIM, n_positions=8, seeds=(0, 1), n_surges=20,
    )
    auc = table.groupby("detector")["auc_attack_vs_surge"].mean()
    recall = table.groupby("detector")["recall"].mean()
    assert auc["D1"] > 0.85, f"спектральний детектор не відрізняє блок: {auc.to_dict()}"
    assert auc["D1"] > auc["B4"] + 0.15, f"перевага над степенем не підтвердилася: {auc.to_dict()}"
    assert recall["D1"] > recall["B4"], f"recall: {recall.to_dict()}"
    # локалізація жертви для цієї форми не визначена
    assert table["top1_accuracy"].isna().all()


def test_block_side_is_recorded():
    edges, windows = noisy_day(200)
    table = sensitivity_table(
        edges, windows, scenarios=("S5",), block_sides=(6, 10), n_bots_grid=(6,),
        victim=VICTIM, n_positions=4, seeds=(0,),
    )
    assert sorted(table["block_side"].unique()) == [6, 10]
    assert table["scenario"].unique().tolist() == ["S5"]
```

- [ ] **Крок 2: Запустити тести, переконатися, що падають**

```bash
.venv/bin/pytest tests/test_injection.py tests/test_pipeline.py tests/test_experiments.py -q
```

Очікується: `ImportError` для `BlockConfig`, `add_coordinated_blocks`,
`TypeError` про невідомий аргумент `block_sides`.

- [ ] **Крок 3: Блок у `src/specad/injection.py`**

```python
BLOCK_TARGET_NET = ip_to_int("203.0.113.0")
BLOCK_TARGET_SIZE = 1 << 8
"""Цілі блоку: 203.0.113.0/24 (TEST-NET-3), окремо від ботів і клієнтів спалаху."""


@dataclass(frozen=True)
class BlockConfig:
    """Скоординована структура: n_sources джерел до n_targets цілей, усі з усіма.

    Степінь кожної вершини дорівнює протилежній стороні блоку, а λ₁ повного двочасткового
    графа K(s,t) становить √(s·t). Тому при s = t = k степінь лишається k, а λ₁ теж k —
    і якщо k менший за фоновий максимальний степінь, лічильник степеня блок не бачить,
    тоді як фоновий λ₁ (≈√Δ для хаба з листками) блок помічає.
    """

    n_sources: int
    n_targets: int
    packets_per_edge: int = 2
    bytes_per_packet: int = 500
    seed: int = 0


def block_addresses(cfg: BlockConfig, exclude: set[int]) -> tuple[np.ndarray, np.ndarray]:
    """Адреси джерел (із діапазону ботів) і цілей (із 203.0.113.0/24)."""
    if cfg.n_targets > BLOCK_TARGET_SIZE:
        raise ValueError(
            f"цілей {cfg.n_targets} більше, ніж діапазон 203.0.113.0/24 ({BLOCK_TARGET_SIZE})"
        )
    sources = bot_ips(cfg.n_sources, cfg.seed, exclude)
    rng = np.random.default_rng(cfg.seed + 1)
    offsets = rng.permutation(BLOCK_TARGET_SIZE)[: cfg.n_targets]
    targets = (BLOCK_TARGET_NET + offsets).astype(np.uint32)
    return sources, targets


def block_frame(
    cfg: BlockConfig, wid: int, win_start_ts: float, sources: np.ndarray, targets: np.ndarray
) -> pd.DataFrame:
    """Ребра блоку: кожне джерело з кожною ціллю."""
    left = np.repeat(sources, len(targets))
    right = np.tile(targets, len(sources))
    return pd.DataFrame(
        {
            "window_id": np.full(left.size, wid, dtype=np.int32),
            "win_start_ts": np.full(left.size, win_start_ts, dtype=np.float64),
            "ip_a": np.minimum(left, right).astype(np.uint32),
            "ip_b": np.maximum(left, right).astype(np.uint32),
            "packets": np.full(left.size, cfg.packets_per_edge, dtype=np.int32),
            "bytes": np.full(
                left.size, cfg.packets_per_edge * cfg.bytes_per_packet, dtype=np.int64
            ),
        }
    )
```

- [ ] **Крок 4: `add_coordinated_blocks` у `src/specad/pipeline.py`**

Будується так само, як `add_benign_surges`, через ті самі помічники `_add_window_traffic` і
`_assemble_day`, але мітки ставляться (це атака):

```python
def add_coordinated_blocks(
    edges: pd.DataFrame,
    windows: pd.DataFrame,
    cfg: BlockConfig,
    positions: Sequence[int],
) -> tuple[pd.DataFrame, pd.DataFrame, np.ndarray]:
    """Скоординовані блоки у вказаних вікнах: ребра, підсумки й мітки атак.

    На відміну від спалаху, це атака, тож мітка ставиться. На відміну від зірки, у блоку
    немає однієї жертви, тому поля локалізації для таких вікон лишаються невизначеними.
    """
```

Кількість доданих пакетів у вікні — `n_sources * n_targets * packets_per_edge`.

- [ ] **Крок 5: Сценарій S5 у `sensitivity_table`**

Підпис отримує `block_sides: Sequence[int] = (6, 8, 12, 16, 24)`. У переборі:

```python
        if scenario == "S5":
            grid = tuple(int(x) for x in block_sides)
        elif scenario == "S3":
            grid = (1,)
        elif scenario == "S4":
            ...
```

а для S5 замість `feature_table_with_injection` використовується блок:

```python
                    if scenario == "S5":
                        block = BlockConfig(
                            n_sources=int(side), n_targets=int(side), seed=int(seed)
                        )
                        positions = choose_start_windows(windows, n_positions, 1, int(seed))
                        block_edges, block_windows, labels = add_coordinated_blocks(
                            surge_edges, surge_windows, block, positions
                        )
                        features = compute_feature_table(
                            block_edges, block_windows, weight=weight, labels=labels
                        )
                        victim_for_row = None  # у блоку немає однієї жертви
                    else:
                        ...
```

(`victim_for_row` передається в `evaluate_on`; для S5 це `None`, тож поля локалізації не з'являються
і в таблиці стають NaN)

У рядок результату додається `"block_side": int(side) if scenario == "S5" else 0`.

- [ ] **Крок 6: CLI**

```python
    ap.add_argument(
        "--block-sides",
        default="6,8,12,16,24",
        help="сторони щільного блоку для сценарію S5 (k джерел × k цілей)",
    )
```

передається як `block_sides=tuple(int(x) for x in args.block_sides.split(","))`.

- [ ] **Крок 7: Специфікація**

У розділі 5.2 до таблиці сценаріїв додається:

```
| S5 | скоординований щільний блок: k джерел × k цілей, усі з усіма (внутрішня сітка ботнету або «ковровий» DDoS по підмережі) | єдина форма, де спектр має перевагу над степенем: степінь кожної вершини лише k, а λ₁ = k |
```

а в розділі 3 твердження новизни 1 замінюється на:

```
  1. показано, що спектральні ознаки виявляють скоординовану розподілену структуру, якої не
     бачать ні лічильники обсягу, ні лічильник максимального степеня, тоді як для атаки на
     одну жертву достатньо степеня. Межа встановлена й теоретично (√Δ ≤ λ₁ ≤ Δ: зірка додає
     степеню N лінійно, а λ₁ — як √N), і експериментально (E1: на сценаріях S1–S4 різниця AUC
     між D1 і B4 у межах 0.003; на сценарії S5 лічильник степеня сліпий, бо степінь блоку
     нижчий за фоновий).
```

- [ ] **Крок 8: Запустити тести**

```bash
.venv/bin/pytest -q
```

Якщо `test_spectral_detector_beats_the_degree_counter_on_coordinated_blocks` падає — **не
послаблювати його**. Це означає, що твердження роботи не захищається навіть на тій формі, де теорія
обіцяє перевагу, і тоді треба повідомити числа: вони стають головним результатом роботи, негативним.

- [ ] **Крок 9: Коміт**

```bash
git add src/specad scripts tests docs
git commit -m "Сценарій S5: структура, якої лічильник степеня не бачить"
```

---

### Задача 24: таблиці для розділу 4 і дешевий S5

**Файли:**
- Створити: `scripts/make_report.py`
- Змінити: `src/specad/experiments.py` (S5 перераховує лише зачеплені вікна)
- Тест: `tests/test_make_report_cli.py`, `tests/test_experiments.py`

**Чому.** Два передостанні боргові пункти перед прогоном на реальних даних.

1. **Результати прогону — це купа CSV**, із яких таблиці для розділу 4 доведеться збирати руками, а
   робити це руками означає помилки в числах, які потім ніхто не зможе перевірити. Скрипт збирає з
   `results/metrics/*.csv` готові таблиці в Markdown: головне порівняння AUC для D1 проти B4 за
   сценаріями, криву recall(N) з розкидом за seed-ами, теоретичний N* проти емпіричного порога,
   метрики на реальних атаках, точність локалізації та вартість вікна. Кожна таблиця підписана тим,
   звідки взялася, тож число в роботі завжди можна прослідкувати до файлу.
2. **Сценарій S5 перераховує ознаки цілого дня** для кожної сторони блоку, тоді як блок зачіпає
   кілька вікон із тисяч. На денному файлі це хвилини на одну комірку сітки. Той самий прийом, що
   вже застосований для зіркових сценаріїв (`only_windows`), робить це секундами — за умови, що
   результат збігається з повним перерахунком до біта.

- [ ] **Крок 1: Написати тести, що падають**

`tests/test_make_report_cli.py`:

```python
"""Скрипт звіту збирає таблиці розділу 4 з CSV експериментів."""
import subprocess
import sys
from pathlib import Path

import pandas as pd

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "make_report.py"


def write_e1(path: Path) -> None:
    rows = []
    for scenario in ("S2", "S5"):
        for n_bots in (12, 100):
            for detector, auc, recall in (("D1", 0.99, 1.0), ("B4", 0.20, 0.05)):
                for seed in (0, 1):
                    rows.append(
                        {
                            "scenario": scenario,
                            "n_bots": n_bots,
                            "block_side": n_bots if scenario == "S5" else 0,
                            "seed": seed,
                            "detector": detector,
                            "recall": recall,
                            "auc_attack_vs_surge": auc,
                            "surge_alarm_rate": 0.05,
                            "fpr_heldout": 0.01,
                            "n_star": 40.0,
                            "k_effective": 3.3,
                            "dt_label": 30,
                        }
                    )
    pd.DataFrame(rows).to_csv(path, index=False)


def test_report_builds_the_main_comparison(tmp_path):
    metrics = tmp_path / "metrics"
    metrics.mkdir()
    write_e1(metrics / "E1_w30.csv")
    out = tmp_path / "chapter4.md"
    proc = subprocess.run(
        [sys.executable, str(SCRIPT), "--metrics-dir", str(metrics), "--out", str(out)],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr
    text = out.read_text()
    # головне порівняння: AUC спектрального детектора проти лічильника степеня
    assert "D1 проти B4" in text
    assert "S5" in text and "S2" in text
    # числа беруться з файлу, а не вигадуються
    assert "0.99" in text and "0.20" in text
    # кожна таблиця посилається на джерело
    assert "E1_w30.csv" in text


def test_report_says_plainly_when_a_file_is_missing(tmp_path):
    metrics = tmp_path / "metrics"
    metrics.mkdir()
    out = tmp_path / "chapter4.md"
    proc = subprocess.run(
        [sys.executable, str(SCRIPT), "--metrics-dir", str(metrics), "--out", str(out)],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr
    text = out.read_text()
    # відсутній експеримент не вигадується і не ховається
    assert "E1" in text and ("немає" in text or "не знайдено" in text)
```

Додати в `tests/test_experiments.py`:

```python
def test_block_scenario_patched_table_matches_a_full_recompute():
    # дешевий перерахунок для S5 не має права змінювати числа експерименту
    from specad.injection import BlockConfig
    from specad.pipeline import add_coordinated_blocks, compute_feature_table

    edges, windows = background(30)
    clean = compute_feature_table(edges, windows)
    cfg = BlockConfig(n_sources=8, n_targets=8, seed=0)
    block_edges, block_windows, labels = add_coordinated_blocks(edges, windows, cfg, [7, 19])
    full = compute_feature_table(block_edges, block_windows, labels=labels)

    from specad.experiments import _patched_block_table

    patched = _patched_block_table(clean, block_edges, block_windows, labels, [7, 19], "log")
    pd.testing.assert_frame_equal(patched[full.columns], full)
```

- [ ] **Крок 2: Запустити тести, переконатися, що падають**

```bash
.venv/bin/pytest tests/test_make_report_cli.py tests/test_experiments.py -q
```

Очікується: немає файлу `scripts/make_report.py` і немає `_patched_block_table`.

- [ ] **Крок 3: Дешевий перерахунок для S5 у `src/specad/experiments.py`**

```python
def _patched_block_table(
    clean: pd.DataFrame,
    edges: pd.DataFrame,
    windows: pd.DataFrame,
    labels: np.ndarray,
    positions: Sequence[int],
    weight: str,
) -> pd.DataFrame:
    """Таблиця ознак для дня з блоками, перераховуючи лише зачеплені вікна.

    Той самий прийом, що й у feature_table_with_injection: блок зачіпає кілька вікон із
    тисяч, а повний перерахунок дня коштує хвилини. Рівність повному перерахунку перевіряє
    test_block_scenario_patched_table_matches_a_full_recompute — оптимізація, що змінює
    числа експерименту, була б гіршою за повільний перебір.
    """
    patch = compute_feature_table(
        edges, windows, weight=weight, labels=labels, only_windows=sorted(set(int(p) for p in positions))
    )
    table = clean.copy()
    table["label"] = labels
    table = table.set_index("window_id")
    patch = patch.set_index("window_id")
    table.loc[patch.index, patch.columns] = patch
    table = table.reset_index()
    narrow = {name: dtype for name, dtype in FEATURE_DTYPES.items() if name in table.columns}
    return table.astype(narrow)
```

(`FEATURE_DTYPES` імпортується з `.pipeline`)

У гілці S5 всередині `sensitivity_table` повний виклик замінюється на:

```python
                        features = _patched_block_table(
                            evaluated_clean, block_edges, block_windows, labels, positions, weight
                        )
```

- [ ] **Крок 4: Реалізувати `scripts/make_report.py`**

Авторитетна версія — сам файл `scripts/make_report.py`: під час реалізації він суттєво розійшовся
з початковим начерком, і копія тут лише вводила б в оману. Вимоги, яким він мусить відповідати (усі покриті
тестами з кроку 1 і додатковими):

- кожна таблиця має рядок `Джерело:` з шляхом файлу відносно `--metrics-dir` і кількістю рядків;
- кожна таблиця оголошує потрібні колонки; якщо якоїсь бракує, замість таблиці стоїть рядок із
  переліком відсутніх колонок, а не виняток;
- відсутній експеримент, порожній або нечитний файл, відсутній каталог — усе це описується в звіті
  словами, і жодне число не вигадується;
- шукаються **усі** відповідні файли рекурсивно, а не перший: прогони для Δt = 10, 30, 60 і для
  різних днів лежать поряд і в підкаталогах, тож `E1_w10.csv` не має підмінювати `E1_w30.csv`;
- сценарії ніколи не усереднюються між собою (те саме правило, що й у рисунках), а `volume_ratio`
  стає ключем групування, якщо в якомусь сценарії його значень більше одного;
- NaN друкується як «—», а не як «nan»;
- для E4 подається зведення з рядком у мілісекундах, бо саме в них вартість вікна цитується в тексті.

- [ ] **Крок 5: Запустити тести**

```bash
.venv/bin/pytest -q
```

- [ ] **Крок 6: Доповнити задачу 13 і README**

У задачі 13 після кроку 8 додається крок: `scripts/make_report.py` збирає таблиці розділу 4, і
саме з цього файлу числа переносяться в текст. У README — той самий рядок у розділі про етап 3.

- [ ] **Крок 7: Коміт**

```bash
git add src/specad scripts tests docs README.md
git commit -m "Таблиці розділу 4 збираються зі результатів, S5 перераховує лише зачеплені вікна"
```

---

### Задача 25: кеш для прогонів зі спалахами й кількісне порівняння з N*

**Файли:**
- Змінити: `src/specad/experiments.py` (`_patched_feature_table` замість двох окремих шляхів)
- Змінити: `scripts/make_report.py` (емпіричні пороги виявлення поряд із N*)
- Тест: `tests/test_experiments.py`, `tests/test_make_report_cli.py`

**Чому.** Два хвости після задачі 24.

1. **Кеш не доходив до прогонів зі спалахами.** Комірка S5 подешевшала в 30 разів, але день зі
   спалахами досі перераховувався повністю для кожного значення сітки, тож із `--surges` виграш
   падав із 30× до 2×. Спалах зачіпає ті самі кілька вікон із тисяч, отже той самий прийом працює
   і тут. Заодно два майже однакові шляхи (блок і зірка) зводяться до одного помічника: тримати
   дві копії гарантії «збігається з повним перерахунком» означає рано чи пізно розійтися.
2. **Порівняння з N* було якісним.** Специфікація обіцяє порівняти теоретичний поріг з емпіричною
   кривою, а в таблицях лежали N* і крива окремо — читач мусив зводити їх очима. Тепер поряд із N*
   стоїть найменше N, за якого середній recall досягає 0.5 і 0.9. Саме це й робить твердження
   перевірним: якщо N* систематично лежить правіше за емпіричний поріг 0.5, умова консервативна,
   як і заявлено; якщо лівіше — заявлена консервативність хибна.

**Інтерфейси:**
- Віддає: `experiments._patched_feature_table(clean, edges, windows, positions, weight, labels=None)`;
  колонки `n_recall50` і `n_recall90` у таблиці N* звіту.

- [ ] **Крок 1: Написати тести, що падають**

Додати в `tests/test_experiments.py`:

```python
def test_patched_table_serves_both_blocks_and_surges():
    # один помічник замість двох шляхів: гарантія рівності повному перерахунку мусить бути одна
    from specad.experiments import _patched_feature_table
    from specad.injection import BlockConfig, SurgeConfig
    from specad.pipeline import add_benign_surges, add_coordinated_blocks, compute_feature_table

    edges, windows = background(30)
    clean = compute_feature_table(edges, windows)

    block_edges, block_windows, labels = add_coordinated_blocks(
        edges, windows, BlockConfig(n_sources=8, n_targets=8, seed=0), [7, 19]
    )
    patched_block = _patched_feature_table(
        clean, block_edges, block_windows, [7, 19], "log", labels=labels
    )
    full_block = compute_feature_table(block_edges, block_windows, labels=labels)
    pd.testing.assert_frame_equal(patched_block[full_block.columns], full_block)

    surge_edges, surge_windows, mask = add_benign_surges(
        edges, windows, SurgeConfig(n_clients=60, n_servers=3), [4, 11]
    )
    patched_surge = _patched_feature_table(clean, surge_edges, surge_windows, [4, 11], "log")
    full_surge = compute_feature_table(surge_edges, surge_windows)
    pd.testing.assert_frame_equal(patched_surge[full_surge.columns], full_surge)


def test_surge_day_is_not_recomputed_in_full():
    # із --surges виграш від кешу не повинен зникати
    import time

    edges, windows = background(400)
    started = time.perf_counter()
    table = sensitivity_table(
        edges, windows, scenarios=("S2",), n_bots_grid=(50, 100), victim=VICTIM,
        n_positions=5, seeds=(0,), n_surges=10,
    )
    elapsed = time.perf_counter() - started
    assert len(table) == 2 * len(DETECTOR_SPECS)
    # повний перерахунок дня для кожного значення сітки коштував би помітно більше;
    # межа вибрана з великим запасом, щоб тест не ловив шум машини
    assert elapsed < 30.0, elapsed
```

Додати в `tests/test_make_report_cli.py`:

```python
def test_report_puts_the_empirical_threshold_next_to_n_star(tmp_path):
    metrics = tmp_path / "metrics"
    metrics.mkdir()
    rows = []
    for n_bots, recall in ((10, 0.1), (20, 0.4), (40, 0.6), (80, 0.95)):
        for seed in (0, 1):
            rows.append(
                {
                    "scenario": "S2",
                    "n_bots": n_bots,
                    "seed": seed,
                    "detector": "D1",
                    "recall": recall,
                    "n_star": 45.0,
                    "k_effective": 3.3,
                    "auc_attack_vs_surge": 0.9,
                    "fpr_heldout": 0.01,
                }
            )
    pd.DataFrame(rows).to_csv(metrics / "E1_w30.csv", index=False)
    out = tmp_path / "chapter4.md"
    proc = subprocess.run(
        [sys.executable, str(SCRIPT), "--metrics-dir", str(metrics), "--out", str(out)],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr
    text = out.read_text()
    assert "n_recall50" in text and "n_recall90" in text
    # recall досягає 0.5 на N = 40 і 0.9 на N = 80
    assert "40" in text and "80" in text
```

- [ ] **Крок 2: Запустити тести, переконатися, що падають**

```bash
.venv/bin/pytest tests/test_experiments.py tests/test_make_report_cli.py -q
```

Очікується: `ImportError` для `_patched_feature_table` і відсутні колонки в таблиці N*.

- [ ] **Крок 3: Один помічник у `src/specad/experiments.py`**

`_patched_block_table` замінюється на загальніший:

```python
def _patched_feature_table(
    clean: pd.DataFrame,
    edges: pd.DataFrame,
    windows: pd.DataFrame,
    positions: Sequence[int],
    weight: str,
    labels: np.ndarray | None = None,
) -> pd.DataFrame:
    """Таблиця ознак дня, у якому змінено лише вікна з positions.

    Служить і блокам (S5), і доброякісним спалахам: тримати два майже однакові шляхи
    означало б рано чи пізно розійтися в гарантії «результат збігається з повним
    перерахунком», а саме ця гарантія захищає числа експерименту.
    """
    patch = compute_feature_table(
        edges,
        windows,
        weight=weight,
        labels=labels,
        only_windows=sorted({int(p) for p in positions}),
    )
    table = clean.copy()
    if labels is not None:
        table["label"] = labels
    table = table.set_index("window_id")
    patch = patch.set_index("window_id")
    table.loc[patch.index, patch.columns] = patch
    table = table.reset_index()
    narrow = {name: dtype for name, dtype in FEATURE_DTYPES.items() if name in table.columns}
    return table.astype(narrow)
```

У `sensitivity_table` день зі спалахами тепер будується через нього:

```python
            evaluated_clean = _patched_feature_table(
                clean, surge_edges, surge_windows, surge_positions, weight
            )
```

а гілка S5 викликає той самий помічник із `labels`.

- [ ] **Крок 4: Емпіричні пороги у `scripts/make_report.py`**

До таблиці N* додаються дві колонки: найменше N, за якого середній по seed-ах recall досягає 0.5
і 0.9, обчислені окремо для кожної пари (сценарій, детектор):

```python
def empirical_threshold(frame: pd.DataFrame, level: float) -> float:
    """Найменше N, за якого середній recall досягає level; NaN, якщо не досягає ніде."""
    curve = frame.groupby("n_bots", as_index=False)["recall"].mean().sort_values("n_bots")
    reached = curve[curve["recall"] >= level]
    return float(reached["n_bots"].iloc[0]) if len(reached) else float("nan")
```

Колонки називаються `n_recall50` і `n_recall90`, і таблиця супроводжується підписом: якщо N* лежить
правіше за `n_recall50`, умова виявлюваності консервативна, як і заявлено в розділі 4.6
специфікації; якщо лівіше — заявлена консервативність не підтверджується і це треба написати в
тексті роботи.

- [ ] **Крок 5: Запустити тести**

```bash
.venv/bin/pytest -q
```

- [ ] **Крок 6: Коміт**

```bash
git add src/specad scripts tests
git commit -m "Кеш працює і зі спалахами, N* порівнюється з емпіричним порогом"
```

---

## Самоперевірка плану

**Покриття специфікації:**

| Розділ специфікації | Задача |
|---|---|
| 4.1 модель графа | 2 (`graph.py`), 3 (`windowing.py`) |
| 4.2 спектральні ознаки | 1 (`spectral.py`), 2 (`features.py`) |
| 4.3 детектори D1/D2, розбиття 60/20/20, поріг за FPR | 7 |
| 4.4 базові методи B1/B2 | 7 (набори колонок) + 10 (`DETECTOR_SPECS`) |
| 4.4 B3 (PCA), необов'язковий | не заплановано окремою задачею — за наявності часу додається як ще один `DetectorSpec`; у графіку це тиждень 7 |
| 4.5 локалізація жертви | 2 (`victim_top1/top3`), 8 (`localization_accuracy`) |
| 4.6 Т1–Т4 | 1 і 2 перевіряють Т1–Т2 тестами на зірці та повному графі; Т4 закодована в `detectability_threshold` (задача 10) і перевіряється в E1 |
| 5.1 реальні дані, зсув часу | 6, 12, 13 |
| 5.2 інжекція S1–S4 | 5, 9 |
| 6 експерименти E1–E4 | 10, 11, 13 |
| 7 архітектура, формати parquet | 4, 9, 11 (схеми в `extract_edges.py`, контракти в шапці плану) |
| 8 верифікація | тести в кожній задачі + задача 13 |

**Прогалини, зафіксовані свідомо:** B3 (PCA-метод) лишається необов'язковим, як і в специфікації; окремої задачі під нього немає, бо він додається одним рядком у `DETECTOR_SPECS` після того, як основні результати отримані.

**Перевірка узгодженості типів:** назви ознак (`lambda1_bin`, `lambda1_w`, `gap_bin`, `ipr_v1`, `lambda2_lsym`) однакові в задачах 2, 7, 10; колонки таблиць ребер (`window_id`, `win_start_ts`, `ip_a`, `ip_b`, `packets`, `bytes`) — у задачах 3, 4, 5, 9; `label` як int8 — у задачах 6, 9, 10; `InjectionConfig` створюється лише через `config_for` у задачах 9–11.

**Заповнювачів немає:** у плані немає «TBD», «реалізувати пізніше» чи кроків без коду.
