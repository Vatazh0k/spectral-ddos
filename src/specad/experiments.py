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
from .evaluate import detection_delay, localization_accuracy, window_metrics
from .features import window_features
from .injection import choose_start_windows, config_for
from .pipeline import compute_feature_table, feature_table_with_injection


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
