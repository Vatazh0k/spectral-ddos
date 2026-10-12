"""Детектори аномалій без учителя та вибір порога за цільовим FPR.

Базові неспектральні методи (B1 за обсягом, B2 за ентропіями, B3 за розміром графа,
B4 за максимальним степенем) — це той самий RobustZDetector, навчений на інших колонках:
так порівняння чесне, бо процедура порогування однакова для всіх.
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
ENTROPY_COLUMNS = ("entropy_nodes",)
"""Базовий метод B2: ентропія розподілу пакетів по вузлах.

Ентропії за адресами джерела й отримувача тут не годяться: їх неможливо відтворити з
агрегатів ребер, тому синтетична інжекція їх не змінює, і метод був би сліпий до неї.
"""
STRUCTURE_COLUMNS = ("n_nodes", "n_edges", "max_degree")
"""Базовий метод B3: розмір графа без спектра.

Для простого графа √Δ ≤ λ₁ ≤ Δ, тому максимальний степінь — найприродніший конкурент
спектральної ознаки. Без цього порівняння твердження «спектр дає більше, ніж підрахунок
вершин, ребер і степенів» лишилося б неперевіреним.
"""
DEGREE_COLUMNS = ("max_degree",)
"""Базовий метод B4: лише максимальний степінь вершини.

Окремо від B3, бо той змішує степінь із розміром графа і провалюється саме через розмір.
Для атаки-зірки це найсильніший неспектральний конкурент: степінь зростає з кількістю
джерел лінійно, а λ₁ — як корінь, тож твердження роботи мусить порівнюватися саме з ним.
"""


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


def required_raw_z(threshold: float, baseline: float, alpha: float, duration: int) -> float:
    """Яким мусить бути незгладжений max |z| атаки, щоб EWMA перетнув поріг за duration вікон.

    Оцінка RobustZDetector — це EWMA(max |z|), тому його поріг виражений у згладжених
    одиницях, а не в одиницях самого z. Для серії з duration однакових вікон рекурсія дає
    s_d = z·(1 − (1 − α)^d) + s₀·(1 − α)^d, звідки й береться потрібне z.

    Це умова для типового (медіанного) стану фону s₀, а не гарантія виявлення: у вікнах
    із гіршими умовами вона не виконується. Заміри на синтетичному дні: при N ≈ N* recall
    близько 0.62, а 1.0 досягається приблизно при 1.5·N*.
    """
    decay = (1.0 - alpha) ** max(int(duration), 1)
    gain = 1.0 - decay
    if gain <= 0.0:
        return float("inf")
    return float((threshold - baseline * decay) / gain)


def time_split(
    n: int, train_frac: float = 0.6, val_frac: float = 0.2
) -> tuple[slice, slice, slice]:
    """Розбиття за часом на навчання / валідацію (поріг) / тест без перемішування."""
    n_train = int(n * train_frac)
    n_val = int(n * val_frac)
    return slice(0, n_train), slice(n_train, n_train + n_val), slice(n_train + n_val, n)
