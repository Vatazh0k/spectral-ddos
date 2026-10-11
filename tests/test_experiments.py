"""Експериментальні функції: калібрування, оцінювання, чутливість, вартість."""
import numpy as np
import pandas as pd

from specad.detectors import MAD_SCALE, SPECTRAL_COLUMNS, VOLUME_COLUMNS, time_split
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
from specad.pipeline import compute_feature_table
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
    # тест про форму таблиці, а не про повтори: один seed
        seeds=(0,),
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
    # тест про форму таблиці, а не про повтори: один seed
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
    # тест про форму таблиці, а не про повтори: один seed
        seeds=(0,),
    )
    recall = table.set_index("detector")["recall"]
    assert recall["D1"] > 0.8
    assert recall["B1"] > 0.8  # обсяг
    assert recall["B2"] > 0.8  # ентропія по вузлах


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


def test_cost_table_takes_the_best_of_several_runs():
    edges, _ = background(5)
    table = cost_table(edges, weight="log", repeats=3)
    assert len(table) == 5
    assert (table["seconds"] > 0).all()
    # найкраще з трьох не може бути гіршим за одне необігріте вимірювання
    assert table["seconds"].max() < 1.0
