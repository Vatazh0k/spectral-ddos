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
from sklearn.metrics import roc_auc_score

from .detectors import (
    DEGREE_COLUMNS,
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
from .injection import BlockConfig, SurgeConfig, choose_start_windows, config_for
from .pipeline import (
    FEATURE_DTYPES,
    add_benign_surges,
    add_coordinated_blocks,
    compute_feature_table,
    feature_table_with_injection,
)

LOCALIZATION_COLUMNS = ("top1_accuracy", "top3_accuracy", "localized_windows")
"""Колонки локалізації жертви: для сценарію без одної жертви (S5) вони не визначені."""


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
    DetectorSpec("B4", DEGREE_COLUMNS, "robust_z"),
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


def busiest_nodes(edges: pd.DataFrame, count: int | None = None) -> np.ndarray:
    """Вузли фону від найнавантаженішого: за кількістю ребер, у які вони входять, за весь день.

    Це сума степенів вузла по вікнах, тобто саме ті сервери, на які й сідає справжній
    наплив клієнтів. Рівні навантаження розв'язуються за зростанням адреси: порядок
    не мусить залежати від того, як pandas упорядковує рівні значення.
    """
    loads = pd.concat([edges["ip_a"], edges["ip_b"]]).value_counts()
    order = np.lexsort((loads.index.to_numpy(), -loads.to_numpy()))
    ranked = loads.index.to_numpy()[order].astype(np.uint32)
    return ranked if count is None else ranked[:count]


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
    surge_servers: int = 0,
    surge_packets: int = 3,
    block_sides: Sequence[int] = (6, 8, 12, 16, 24),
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

    Спалах будується для кожного значення сітки окремо й у масштабі атаки: стільки клієнтів,
    скільки ботів (surge_clients > 0 фіксує це число), і n // 20 серверів (surge_servers > 0
    фіксує їх кількість), по surge_packets пакетів на клієнта. Серверами стають найбільш
    навантажені вузли фону, а не свіжі вигадані адреси: справжній наплив клієнтів іде саме
    на них, і лише тоді він підіймає степінь наявної вершини. Спалах із вигаданими серверами
    — ліс роз'єднаних зірок зі степенем 10 і λ₁ ≈ 3.2, нижче за фон, — не міг би збудити
    жодної концентраційної ознаки за жодного розміру, тож як контроль був надто слабким.
    Калібрування лишається на чистому дні без спалахів: інакше детектор навчився б вважати
    наплив клієнтів типовим тлом, і експеримент втратив би сенс.

    auc_attack_vs_surge — ROC-AUC розрізнення атакованих вікон і вікон зі спалахом на
    оцінюваному дні. Вона не залежить від порога, тому саме її подають як головне порівняння:
    фактичні частки хибних тривог у детекторів різні, і «однаковий recall» не означає
    однакових умов. Порівнювати спектральні детектори слід із B4 (лише max_degree), а не з B3.

    Частку хибних тривог на спалахах рахують на добі зі спалахами, але без атак. EWMA
    переносить сплеск атаки на кілька наступних вікон, тож на добі з атаками спалах одразу
    після атаки здавався б хибною тривогою спалаху, а сила атаки впливала б на «хибні»
    тривоги; через це число не залежить ні від сценарію, ні від seed-а, а від N залежить
    лише через розмір спалаху.

    Сценарій S5 — скоординований щільний блок k джерел × k цілей, усі з усіма; сітка k задана
    block_sides, а n_bots_grid до нього не застосовується. Степінь кожної вершини блоку
    дорівнює k, а λ₁ = k: за k нижчого від фонового максимального степеня лічильник степеня
    блок не бачить, а спектральний детектор бачить. Єдиної жертви тут немає, тож
    victim_degree, n_star і поля локалізації (top1_accuracy, top3_accuracy, localized_windows)
    у рядках S5 — NaN, а volume_ratio теж NaN: обсяг блоку задає k, а не частка медіани.
    Колонка n_bots для S5 дорівнює k (кількості джерел), block_side — теж k, а в решти
    сценаріїв block_side = 0. Спалах масштабується разом з k, як і з N для зірки.
    """
    clean = compute_feature_table(edges, windows, weight=weight)
    calibrated = {spec.name: (spec, *calibrate(clean, spec, fpr_target)) for spec in specs}

    train, _, held_out = time_split(len(clean))
    heldout_fpr: dict[str, float] = {}
    for name, (spec, det, thr) in calibrated.items():
        scores = det.score(clean[list(spec.columns)].to_numpy(dtype=np.float64))
        heldout_fpr[name] = float(alarms(scores[held_out], thr).mean())

    # оцінюваний день: ті самі вікна, але зі спалахами; калібрування вище їх не бачило.
    # Спалах залежить від N, тож день будується ліниво для кожного значення сітки й
    # кешується між сценаріями, які ділять значення сітки. Ознаки такого дня беруться із
    # чистої таблиці з перерахунком лише вікон спалахів (_patched_feature_table).
    surge_positions = choose_start_windows(windows, n_surges, 1, 7919) if n_surges else []
    ranked_nodes = busiest_nodes(edges) if n_surges else None
    no_surges = (
        edges,
        windows,
        np.zeros(len(windows), dtype=bool),
        clean,
        {name: float("nan") for name in calibrated},
    )
    evaluated_days: dict[int, tuple] = {}

    def evaluated_day(n_bots: int) -> tuple:
        """(ребра, вікна, маска спалахів, ознаки, частка тривог на спалахах) для N ботів."""
        if not n_surges:
            return no_surges
        if n_bots not in evaluated_days:
            n_clients = surge_clients or n_bots
            surge_cfg = SurgeConfig(
                n_clients=n_clients,
                n_servers=surge_servers or max(1, n_clients // 20),
                packets_per_client=surge_packets,
            )
            day_edges, day_windows, day_mask = add_benign_surges(
                edges, windows, surge_cfg, surge_positions,
                targets=ranked_nodes[: surge_cfg.n_servers],
            )
            day_features = _patched_feature_table(
                clean, day_edges, day_windows, surge_positions, weight
            )
            rates = {
                name: _alarm_rate_on(day_features, spec, det, thr, day_mask)
                for name, (spec, det, thr) in calibrated.items()
            }
            evaluated_days[n_bots] = (day_edges, day_windows, day_mask, day_features, rates)
        return evaluated_days[n_bots]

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
        # S5 має власну сітку сторін блоку; S3 — сценарій одного джерела, тож сітка кількості
        # ботів не застосовується до жодного з двох
        if scenario == "S5":
            grid = tuple(int(x) for x in block_sides)
        elif scenario == "S3":
            grid = (1,)
        elif scenario == "S4":
            # специфікація, розділ 5.2; dict.fromkeys не дублює 5000, якщо його вже задано
            grid = tuple(dict.fromkeys((*(int(x) for x in n_bots_grid), 5000)))
        else:
            grid = tuple(int(x) for x in n_bots_grid)
        for n_bots in grid:
            surge_edges, surge_windows, surge_mask, evaluated_clean, surge_alarm_rate = (
                evaluated_day(int(n_bots))
            )
            # у S5 немає частки медіани обсягу, тож сітка інтенсивностей до нього не застосовується
            for ratio in (None,) if scenario == "S5" else volume_ratios:
                for seed in seeds:
                    if scenario == "S5":
                        duration = 1
                        block = BlockConfig(
                            n_sources=int(n_bots), n_targets=int(n_bots), seed=int(seed)
                        )
                        positions = choose_start_windows(windows, n_positions, duration, int(seed))
                        block_edges, block_windows, labels = add_coordinated_blocks(
                            surge_edges, surge_windows, block, positions
                        )
                        features = _patched_feature_table(
                            evaluated_clean, block_edges, block_windows, positions, weight,
                            labels=labels,
                        )
                        victim_for_row = None  # у блоку немає однієї жертви
                    else:
                        overrides: dict = {"seed": int(seed)}
                        if ratio is not None:
                            overrides["volume_ratio"] = float(ratio)
                        cfg = config_for(scenario, n_bots=int(n_bots), victim=victim, **overrides)
                        duration = cfg.duration
                        positions = choose_start_windows(windows, n_positions, duration, int(seed))
                        features = feature_table_with_injection(
                            evaluated_clean, surge_edges, surge_windows, cfg, positions,
                            weight=weight,
                        )
                        victim_for_row = victim
                    k_effective = n_star = float("nan")
                    if det_d1 is not None:
                        k_effective = required_raw_z(thr_d1, d1_baseline, det_d1.alpha, duration)
                        if scenario != "S5":  # умова Т4 описує зірку на одну жертву
                            n_star = detectability_threshold(
                                clean["lambda1_bin"].to_numpy()[train],
                                victim_degree,
                                k=k_effective,
                            )
                    attacked = features["label"].to_numpy().astype(bool)
                    for name, (spec, det, thr) in calibrated.items():
                        metrics = evaluate_on(features, spec, det, thr, victim=victim_for_row)
                        rows.append(
                            {
                                "scenario": scenario,
                                "n_bots": int(n_bots),
                                "block_side": int(n_bots) if scenario == "S5" else 0,
                                "volume_ratio": (
                                    float("nan") if scenario == "S5" else cfg.volume_ratio
                                ),
                                "seed": int(seed),
                                "victim_degree": (
                                    float("nan") if scenario == "S5" else victim_degree
                                ),
                                "n_star": n_star,
                                "k_effective": k_effective,
                                "fpr_heldout": heldout_fpr[name],
                                "surge_windows": int(surge_mask.sum()),
                                "surge_alarm_rate": surge_alarm_rate[name],
                                "auc_attack_vs_surge": _auc_attack_vs_surge(
                                    features, spec, det, attacked, surge_mask
                                ),
                                **{column: float("nan") for column in LOCALIZATION_COLUMNS},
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
