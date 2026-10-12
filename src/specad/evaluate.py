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
