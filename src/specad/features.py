"""Збірка вектора спектральних ознак одного вікна та локалізація жертви."""

from __future__ import annotations

import numpy as np
import pandas as pd

from . import spectral
from .graph import build_adjacency, max_degree, node_packet_entropy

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
    # один розклад A_bin на λ₁, v₁ і λ₂: два незалежні виклики давали б λ₁ у ознаці
    # й λ₁ у проміжку, що відрізняються на похибку методу, і розкладали б матрицю двічі
    vals, vecs = spectral.top_eigenpairs(A_bin, k=2)
    lam1_bin = float(vals[0])
    v1 = vecs[:, 0] if A_bin.shape[0] else np.zeros(0)
    if v1.size:
        # стабільний порядок: компоненти v₁ у зірці відрізняються на ~1e-17, тому
        # нестабільне сортування давало б різний top3 на різних збірках BLAS
        order = np.lexsort((nodes, -np.round(np.abs(v1), 12)))[:3]
        top3 = [int(nodes[i]) for i in order]
    else:
        top3 = []
    return {
        "lambda1_bin": lam1_bin,
        "lambda1_w": float(spectral.top_eigenvalues(A_w, k=1)[0]),
        "gap_bin": float(vals[0] - vals[1]),
        "ipr_v1": spectral.ipr(v1),
        "lambda2_lsym": spectral.lambda2_normalized_laplacian(A_bin),
        "n_nodes": int(A_bin.shape[0]),
        "n_edges": int(A_bin.nnz // 2),
        "max_degree": max_degree(A_bin),
        "entropy_nodes": node_packet_entropy(edges),
        "victim_top1": top3[0] if top3 else 0,
        "victim_top3": top3,
    }
