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
    STRUCTURE_COLUMNS,
    VOLUME_COLUMNS,
    IForestDetector,
    RobustZDetector,
    alarms,
    choose_threshold,
    required_raw_z,
    time_split,
)
from .evaluate import detection_delay, localization_accuracy, window_metrics
from .features import window_features
from .injection import SurgeConfig, choose_start_windows, config_for
from .pipeline import add_benign_surges, compute_feature_table, feature_table_with_injection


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
    DetectorSpec("B3", STRUCTURE_COLUMNS, "robust_z"),
)


def build_detector(spec: DetectorSpec):
    """Нова ненавчена модель за описом."""
    if spec.kind == "robust_z":
        return RobustZDetector()
    if spec.kind == "iforest":
        return IForestDetector()
    raise ValueError(f"невідомий вид детектора: {spec.kind!r}")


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


def calibrate(normal_features: pd.DataFrame, spec: DetectorSpec, fpr_target: float = 0.01):
    """Навчання на train-частині нормального дня і поріг на val-частині.

    Оцінки рахуються на всьому ряду, і лише потім береться валідаційний зріз: EWMA
    у RobustZDetector причинне, тож оцінювання самого зрізу перезапустило б згладжування
    з його першого вікна і дало б поріг, не порівнянний з оцінками на повному ряді.
    """
    X = _finite_matrix(normal_features, spec)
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
    X = _finite_matrix(features, spec)
    scores = detector.score(X)
    y_pred = alarms(scores, threshold).astype(int)
    y_true = features["label"].to_numpy().astype(int)
    keep = (
        features["excluded"].to_numpy() == 0
        if "excluded" in features.columns
        else np.ones(len(features), dtype=bool)
    )
    out = window_metrics(y_true[keep], y_pred[keep], scores[keep])
    # «fpr» тут порахований по всьому поданому ряді, включно з хвостами EWMA після атак,
    # тому головною метрикою хибних тривог є fpr_heldout із чистої відкладеної частини
    out["fpr_all_windows"] = out.pop("fpr")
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


def detectability_threshold(
    normal_lambda1: np.ndarray, victim_degree: float, k: float = 3.0
) -> float:
    """N* з умови Т4: найменша кількість джерел, за якої sqrt(d_v + N) > μ̂ + k·σ̂.

    Це поріг для типових (медіанних) умов фону, а не гарантія виявлення: базова оцінка й
    степінь жертви беруться медіанними, тож приблизно для половини вікон умови гірші.
    Заміри: при N ≈ N* recall близько 0.62, а 1.0 досягається приблизно при 1.5·N*.
    """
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
    n_surges: int = 0,
    surge_clients: int = 0,
) -> pd.DataFrame:
    """E1: recall залежно від сценарію, кількості джерел, інтенсивності та детектора.

    Калібрування — на чистих ознаках того ж дня, оцінювання — на ознаках з інжекцією.
    Кожна конфігурація проходиться для кількох seed-ів, бо при 20 інжектованих позиціях
    біноміальна похибка recall досягає ±11 відсоткових пунктів, і крива по одному seed
    була б читанням шуму.

    fpr_heldout — головна частка хибних тривог: її міряють на відкладеній частині чистого
    дня, якої не бачили ні навчання, ні вибір порога. fpr_all_windows порахована по всьому
    інжектованому дню, включно з хвостами EWMA після атак, і є лише допоміжною.

    N* залежить від тривалості атаки. Оцінка D1 — це EWMA(max |z|), тож її поріг виражений
    у згладжених одиницях і не є k з умови Т4. Потрібне незгладжене z (колонка k_effective)
    дає required_raw_z з рекурсії EWMA; μ̂ і σ̂ для N* беруться з навчальної частини, на якій
    детектор і навчався. Без повного спектрального набору (leave-one-out у E3) обидві
    колонки — NaN: теоретичний поріг для урізаного набору не визначений.

    n_surges додає до оцінюваного дня доброякісні спалахи (flash crowd) з міткою 0, а
    surge_alarm_rate — це частка тривог детектора саме на цих вікнах. Лічильники обсягу
    реагують і на атаку, і на наплив клієнтів, а спектральні ознаки мусять відрізняти
    концентрацію від обсягу; без цього контролю порівняння з лічильниками нічого не доводить.
    surge_clients = 0 означає «стільки клієнтів, скільки джерел у найбільшій атаці сітки».
    Калібрування лишається на чистому дні без спалахів: інакше детектор навчився б вважати
    наплив клієнтів типовим тлом, і експеримент втратив би сенс.

    Частку хибних тривог на спалахах рахують на добі зі спалахами, але без атак. EWMA
    переносить сплеск атаки на кілька наступних вікон, тож на добі з атаками спалах одразу
    після атаки здавався б хибною тривогою спалаху, а сила атаки впливала б на «хибні»
    тривоги; через це число не залежить ні від сценарію, ні від N, ні від seed-а.
    """
    clean = compute_feature_table(edges, windows, weight=weight)
    calibrated = {spec.name: (spec, *calibrate(clean, spec, fpr_target)) for spec in specs}

    train, _, held_out = time_split(len(clean))
    heldout_fpr: dict[str, float] = {}
    for name, (spec, det, thr) in calibrated.items():
        scores = det.score(clean[list(spec.columns)].to_numpy(dtype=np.float64))
        heldout_fpr[name] = float(alarms(scores[held_out], thr).mean())

    # оцінюваний день: ті самі вікна, але зі спалахами; калібрування вище їх не бачило
    surge_mask = np.zeros(len(windows), dtype=bool)
    surge_edges, surge_windows = edges, windows
    evaluated_clean = clean
    if n_surges:
        n_clients = surge_clients or max(int(x) for x in n_bots_grid)
        surge_cfg = SurgeConfig(n_clients=n_clients, n_servers=max(2, n_clients // 10))
        surge_positions = choose_start_windows(windows, n_surges, 1, 7919)
        surge_edges, surge_windows, surge_mask = add_benign_surges(
            edges, windows, surge_cfg, surge_positions
        )
        evaluated_clean = compute_feature_table(surge_edges, surge_windows, weight=weight)
    surge_alarm_rate = {
        name: _alarm_rate_on(evaluated_clean, spec, det, thr, surge_mask)
        for name, (spec, det, thr) in calibrated.items()
    }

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
    if spectral:
        spec_d1, det_d1, thr_d1 = calibrated[spectral[0].name]
        d1_scores = det_d1.score(clean[list(spec_d1.columns)].to_numpy(dtype=np.float64))
        d1_baseline = float(np.median(d1_scores[train]))
    else:
        det_d1 = thr_d1 = d1_baseline = None

    rows: list[dict] = []
    for scenario in scenarios:
        # S3 — сценарій одного джерела, тож сітка кількості ботів до нього не застосовується
        if scenario == "S3":
            grid = (1,)
        elif scenario == "S4":
            # специфікація, розділ 5.2; dict.fromkeys не дублює 5000, якщо його вже задано
            grid = tuple(dict.fromkeys((*(int(x) for x in n_bots_grid), 5000)))
        else:
            grid = tuple(int(x) for x in n_bots_grid)
        for n_bots in grid:
            for ratio in volume_ratios:
                for seed in seeds:
                    overrides: dict = {"seed": int(seed)}
                    if ratio is not None:
                        overrides["volume_ratio"] = float(ratio)
                    cfg = config_for(scenario, n_bots=int(n_bots), victim=victim, **overrides)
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
                    positions = choose_start_windows(windows, n_positions, cfg.duration, int(seed))
                    features = feature_table_with_injection(
                        evaluated_clean, surge_edges, surge_windows, cfg, positions, weight=weight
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
                                "k_effective": k_effective,
                                "fpr_heldout": heldout_fpr[name],
                                "surge_windows": int(surge_mask.sum()),
                                "surge_alarm_rate": surge_alarm_rate[name],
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
