"""Експериментальні функції: калібрування, оцінювання, чутливість, вартість."""
import numpy as np
import pandas as pd
import pytest

from specad.detectors import (
    MAD_SCALE,
    SPECTRAL_COLUMNS,
    VOLUME_COLUMNS,
    alarms,
    time_split,
)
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


def test_detector_specs_cover_d1_d2_b1_b2_b3_b4():
    names = [s.name for s in DETECTOR_SPECS]
    assert names == ["D1", "D2", "B1", "B2", "B3", "B4"]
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
    assert metrics["fpr_all_windows"] <= 0.05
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
    assert set(table.columns) >= {"scenario", "n_bots", "detector", "recall", "fpr_all_windows", "n_star"}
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
    assert without_them["fpr_all_windows"] < with_them["fpr_all_windows"]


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


def test_s4_grid_is_extended_to_5000_sources():
    # специфікація, розділ 5.2: для S4 сітка розширюється до {5000}
    edges, windows = background(40)
    table = sensitivity_table(
        edges, windows, scenarios=("S4",), n_bots_grid=(10,), victim=VICTIM,
        n_positions=2, seeds=(0,),
    )
    assert sorted(table["n_bots"].unique()) == [10, 5000]
    other = sensitivity_table(
        edges, windows, scenarios=("S1",), n_bots_grid=(10,), victim=VICTIM,
        n_positions=2, seeds=(0,),
    )
    assert other["n_bots"].unique().tolist() == [10]  # інші сценарії сітку не розширюють


def test_structural_baseline_is_part_of_the_comparison():
    names = [spec.name for spec in DETECTOR_SPECS]
    assert names == ["D1", "D2", "B1", "B2", "B3", "B4"]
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


def test_calibration_rejects_non_finite_features_too():
    # те саме правило діє й на навчанні: NaN у train-частині зіпсував би медіану й MAD
    features = normal_features(200)
    features.loc[10, "lambda1_bin"] = np.inf
    with pytest.raises(ValueError, match="скінченн"):
        calibrate(features, DETECTOR_SPECS[0])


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


def noisy_day(n_windows: int = 150, seed: int = 0) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Фон зі змінним числом ребер і різними хабами: константний фон дає MAD = 0 і порогів 0."""
    rng = np.random.default_rng(seed)
    clients = np.array([ip_to_int(f"10.1.0.{i + 1}") for i in range(60)], dtype=np.int64)
    servers = np.array([VICTIM] + [ip_to_int(f"192.168.10.{k}") for k in range(60, 65)], dtype=np.int64)
    frames, summary = [], []
    for wid in range(n_windows):
        n_flows = int(rng.integers(30, 70))
        c = rng.choice(clients, size=n_flows)
        sv = rng.choice(servers, size=n_flows, p=[0.4, 0.2, 0.15, 0.1, 0.1, 0.05])
        frame = pd.DataFrame({"ip_a": np.minimum(c, sv), "ip_b": np.maximum(c, sv)})
        frame = frame.groupby(["ip_a", "ip_b"], as_index=False).size()
        frame["packets"] = frame["size"] * 5
        frame["window_id"], frame["win_start_ts"], frame["bytes"] = wid, 1000.0 + 30.0 * wid, frame["packets"] * 600
        frames.append(frame[["window_id", "win_start_ts", "ip_a", "ip_b", "packets", "bytes"]])
        summary.append((wid, 1000.0 + 30.0 * wid, int(frame["packets"].sum()), len(frame)))
    edges = pd.concat(frames, ignore_index=True).astype(
        {"window_id": "int32", "ip_a": "uint32", "ip_b": "uint32", "packets": "int32", "bytes": "int64"}
    )
    windows = pd.DataFrame(summary, columns=["window_id", "win_start_ts", "packets", "n_edges"])
    windows["bytes"] = windows["packets"].astype("int64") * 600
    windows["n_nodes"] = windows["n_edges"]
    windows["entropy_src"], windows["entropy_dst"] = 5.0, 5.0
    windows["late_packets"] = 0
    return edges, windows.astype({"window_id": "int32", "packets": "int64", "n_nodes": "int32", "n_edges": "int32"})


def test_surge_false_alarms_are_measured_on_the_day_without_attacks():
    # EWMA переносить сплеск атаки на кілька наступних вікон; якби частку хибних тривог брали
    # з доби з атаками, вікно спалаху одразу після атаки рахувалося б хибною тривогою спалаху
    from specad.detectors import alarms
    from specad.experiments import busiest_nodes
    from specad.injection import SurgeConfig, choose_start_windows
    from specad.pipeline import add_benign_surges

    edges, windows = noisy_day()
    table = sensitivity_table(
        edges, windows, scenarios=("S2",), n_bots_grid=(60, 150), victim=VICTIM,
        n_positions=30, seeds=(0, 1), n_surges=40,
    )
    # частка не залежить від seed-а, тобто від того, куди потрапили атаки
    assert (table.groupby(["detector", "n_bots"])["surge_alarm_rate"].nunique() == 1).all()

    clean = compute_feature_table(edges, windows)
    ranked = busiest_nodes(edges)
    for n_bots in (60, 150):
        # спалах будується окремо для кожного N, у масштабі атаки, і сідає на найбільш
        # навантажені сервери фону
        cfg = SurgeConfig(n_clients=n_bots, n_servers=max(1, n_bots // 20))
        surged_edges, surged_windows, mask = add_benign_surges(
            edges, windows, cfg, choose_start_windows(windows, 40, 1, 7919),
            targets=ranked[: cfg.n_servers],
        )
        surged = compute_feature_table(surged_edges, surged_windows)
        for spec in DETECTOR_SPECS:
            det, thr = calibrate(clean, spec)
            scores = det.score(surged[list(spec.columns)].to_numpy(dtype=np.float64))
            rows = table[(table["detector"] == spec.name) & (table["n_bots"] == n_bots)]
            assert rows["surge_alarm_rate"].iloc[0] == pytest.approx(alarms(scores[mask], thr).mean())


def test_surges_do_not_enter_the_calibration():
    # поріг калібрується на чистому дні: спалахи в оцінюваному дні його не зсувають
    edges, windows = background(80)
    kwargs = dict(
        scenarios=("S2",), n_bots_grid=(100,), victim=VICTIM, n_positions=4, seeds=(0,)
    )
    plain = sensitivity_table(edges, windows, **kwargs)
    surged = sensitivity_table(edges, windows, n_surges=6, **kwargs)
    assert plain["threshold"].tolist() == surged["threshold"].tolist()
    assert plain["fpr_heldout"].tolist() == surged["fpr_heldout"].tolist()
    assert plain["surge_alarm_rate"].isna().all() and plain["surge_windows"].eq(0).all()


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


def test_busiest_nodes_are_ranked_by_load_with_a_stable_tie_break():
    from specad.experiments import busiest_nodes

    edges, _ = noisy_day(60)
    ranked = busiest_nodes(edges)
    loads = pd.concat([edges["ip_a"], edges["ip_b"]]).value_counts()
    # найнавантаженіший вузол фону — жертва фікстури: вона отримує 40 % потоків
    assert int(ranked[0]) == VICTIM
    assert ranked.dtype == np.uint32 and len(ranked) == len(loads)
    ordered = loads.loc[ranked.astype(loads.index.dtype)].to_numpy()
    assert (np.diff(ordered) <= 0).all()
    # рівні навантаження розв'язуються за зростанням адреси, тож порядок відтворюваний
    tied = np.flatnonzero(np.diff(ordered) == 0)
    assert all(ranked[i] < ranked[i + 1] for i in tied)
    assert np.array_equal(busiest_nodes(edges, 3), ranked[:3])


def test_surge_scales_with_the_attack_and_lands_on_background_servers():
    # спалах будується для кожного N окремо: стільки клієнтів, скільки ботів, і n // 20 серверів
    from specad.experiments import busiest_nodes
    from specad.injection import SurgeConfig, choose_start_windows
    from specad.pipeline import add_benign_surges

    edges, windows = noisy_day(60)
    ranked = busiest_nodes(edges)
    positions = choose_start_windows(windows, 4, 1, 7919)
    for n_bots, servers in ((40, 2), (200, 10)):
        cfg = SurgeConfig(n_clients=n_bots, n_servers=servers)
        out_edges, _, mask = add_benign_surges(
            edges, windows, cfg, positions, targets=ranked[:servers]
        )
        added = out_edges.merge(edges, how="left", indicator=True, on=list(edges.columns))
        added = added[added["_merge"] == "left_only"]
        assert len(added) == 4 * n_bots
        touched = pd.concat([added["ip_a"], added["ip_b"]])
        hit = touched[touched.isin(ranked[:servers])]
        assert len(hit) == len(added)  # кожне ребро спалаху кінчається на цільовому сервері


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


def test_block_scenario_patched_table_matches_a_full_recompute():
    # дешевий перерахунок для S5 не має права змінювати числа експерименту
    from specad.injection import BlockConfig
    from specad.pipeline import add_coordinated_blocks, compute_feature_table

    edges, windows = background(30)
    clean = compute_feature_table(edges, windows)
    cfg = BlockConfig(n_sources=8, n_targets=8, seed=0)
    block_edges, block_windows, labels = add_coordinated_blocks(edges, windows, cfg, [7, 19])
    full = compute_feature_table(block_edges, block_windows, labels=labels)

    from specad.experiments import _patched_feature_table

    patched = _patched_feature_table(clean, block_edges, block_windows, [7, 19], "log", labels=labels)
    pd.testing.assert_frame_equal(patched[full.columns], full)


@pytest.mark.parametrize("weight", ["bin", "log", "raw"])
@pytest.mark.parametrize("side", [6, 12, 24])
def test_patched_feature_table_block_matches_for_every_side_and_weight(side, weight):
    # перевірка однієї сторони блоку й однієї ваги нічого не каже про решту сітки E1/E3
    from specad.experiments import _patched_feature_table
    from specad.injection import BlockConfig
    from specad.pipeline import add_coordinated_blocks

    edges, windows = background(30)
    clean = compute_feature_table(edges, windows, weight=weight)
    cfg = BlockConfig(n_sources=side, n_targets=side, seed=3)
    block_edges, block_windows, labels = add_coordinated_blocks(edges, windows, cfg, [2, 7, 8, 29])
    full = compute_feature_table(block_edges, block_windows, weight=weight, labels=labels)
    patched = _patched_feature_table(
        clean, block_edges, block_windows, [2, 7, 8, 29], weight, labels=labels
    )
    pd.testing.assert_frame_equal(patched[full.columns], full)


def test_patched_feature_table_block_handles_a_block_in_a_window_without_background_edges():
    # у справжньому дні трапляються вікна без трафіку: рядок у таблиці вікон є, ребер немає.
    # Чисті ознаки такого вікна — ознаки порожнього графа, і заплатка мусить їх замінити
    from specad.experiments import _patched_feature_table
    from specad.injection import BlockConfig
    from specad.pipeline import add_coordinated_blocks

    edges, windows = background(30)
    edges = edges[edges["window_id"] != 7].reset_index(drop=True)
    windows.loc[windows["window_id"] == 7, ["packets", "bytes", "n_nodes", "n_edges"]] = 0
    windows.loc[windows["window_id"] == 7, ["entropy_src", "entropy_dst"]] = 0.0
    assert 7 not in set(edges["window_id"])

    clean = compute_feature_table(edges, windows)
    cfg = BlockConfig(n_sources=8, n_targets=8, seed=1)
    block_edges, block_windows, labels = add_coordinated_blocks(edges, windows, cfg, [7, 19])
    assert (block_edges["window_id"] == 7).sum() == 64  # у вікні лише блок

    full = compute_feature_table(block_edges, block_windows, labels=labels)
    patched = _patched_feature_table(clean, block_edges, block_windows, [7, 19], "log", labels=labels)
    pd.testing.assert_frame_equal(patched[full.columns], full)
    # і заплатка справді змінила це вікно, а не повернула ознаки порожнього графа
    assert patched.loc[patched["window_id"] == 7, "n_edges"].item() == 64
    assert clean.loc[clean["window_id"] == 7, "n_edges"].item() == 0


def test_patched_feature_table_block_matches_on_a_noisy_day_with_surges_under_the_block():
    # так S5 і працює: блок кладеться на день зі спалахами, а «чистою» таблицею служить
    # таблиця цього дня зі спалахами. Один зі спалахів збігається з вікном блоку
    from specad.experiments import _patched_feature_table
    from specad.injection import BlockConfig, SurgeConfig
    from specad.pipeline import add_benign_surges, add_coordinated_blocks

    edges, windows = noisy_day(60)
    surge_edges, surge_windows, _ = add_benign_surges(
        edges, windows, SurgeConfig(n_clients=40, n_servers=2, packets_per_client=3), [10, 33, 50]
    )
    day = compute_feature_table(surge_edges, surge_windows)
    cfg = BlockConfig(n_sources=12, n_targets=12, seed=0)
    positions = [4, 10, 41]  # 10 несе і спалах, і блок
    block_edges, block_windows, labels = add_coordinated_blocks(
        surge_edges, surge_windows, cfg, positions
    )
    full = compute_feature_table(block_edges, block_windows, labels=labels)
    patched = _patched_feature_table(
        day, block_edges, block_windows, positions, "log", labels=labels
    )
    pd.testing.assert_frame_equal(patched[full.columns], full)
    # блок справді змінив числа вікна 10, інакше перевірка нічого б не доводила
    assert patched.loc[patched["window_id"] == 10, "lambda1_bin"].item() != (
        day.loc[day["window_id"] == 10, "lambda1_bin"].item()
    )


def test_patched_feature_table_block_does_not_touch_the_clean_table_it_was_given():
    from specad.experiments import _patched_feature_table
    from specad.injection import BlockConfig
    from specad.pipeline import add_coordinated_blocks

    edges, windows = background(20)
    clean = compute_feature_table(edges, windows)
    snapshot = clean.copy(deep=True)
    cfg = BlockConfig(n_sources=8, n_targets=8, seed=0)
    block_edges, block_windows, labels = add_coordinated_blocks(edges, windows, cfg, [5])
    _patched_feature_table(clean, block_edges, block_windows, [5], "log", labels=labels)
    pd.testing.assert_frame_equal(clean, snapshot)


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


@pytest.mark.parametrize("weight", ["bin", "log", "raw"])
def test_patched_feature_table_surge_matches_for_every_weight_on_a_noisy_day(weight):
    # спалахи крутяться по всій сітці ваг E3, а не лише на "log" і не лише на сталому фоні
    from specad.experiments import _patched_feature_table, busiest_nodes
    from specad.injection import SurgeConfig
    from specad.pipeline import add_benign_surges

    edges, windows = noisy_day(60)
    clean = compute_feature_table(edges, windows, weight=weight)
    cfg = SurgeConfig(n_clients=50, n_servers=3, packets_per_client=3)
    positions = [3, 17, 18, 59]  # сусідні вікна й останнє вікно дня
    surge_edges, surge_windows, mask = add_benign_surges(
        edges, windows, cfg, positions, targets=busiest_nodes(edges, 3)
    )
    full = compute_feature_table(surge_edges, surge_windows, weight=weight)
    patched = _patched_feature_table(clean, surge_edges, surge_windows, positions, weight)
    pd.testing.assert_frame_equal(patched[full.columns], full)
    # спалахи справді змінили числа, інакше рівність нічого б не доводила
    assert (patched.loc[mask, "lambda1_bin"].to_numpy() != clean.loc[mask, "lambda1_bin"].to_numpy()).all()
    # мітки не з'являються: спалах — нормальний трафік
    assert (patched["label"] == 0).all()


def test_patched_feature_table_surge_handles_a_window_without_background_edges():
    from specad.experiments import _patched_feature_table
    from specad.injection import SurgeConfig
    from specad.pipeline import add_benign_surges

    edges, windows = background(30)
    edges = edges[edges["window_id"] != 7].reset_index(drop=True)
    windows.loc[windows["window_id"] == 7, ["packets", "bytes", "n_nodes", "n_edges"]] = 0
    windows.loc[windows["window_id"] == 7, ["entropy_src", "entropy_dst"]] = 0.0
    clean = compute_feature_table(edges, windows)
    surge_edges, surge_windows, _ = add_benign_surges(
        edges, windows, SurgeConfig(n_clients=20, n_servers=2), [7, 12]
    )
    full = compute_feature_table(surge_edges, surge_windows)
    patched = _patched_feature_table(clean, surge_edges, surge_windows, [7, 12], "log")
    pd.testing.assert_frame_equal(patched[full.columns], full)
    # заплатка справді замінила ознаки порожнього графа
    assert patched.loc[patched["window_id"] == 7, "n_edges"].item() > 0
    assert clean.loc[clean["window_id"] == 7, "n_edges"].item() == 0


def test_patched_feature_table_does_not_touch_the_clean_table_on_surges_either():
    from specad.experiments import _patched_feature_table
    from specad.injection import SurgeConfig
    from specad.pipeline import add_benign_surges

    edges, windows = background(20)
    clean = compute_feature_table(edges, windows)
    snapshot = clean.copy(deep=True)
    surge_edges, surge_windows, _ = add_benign_surges(
        edges, windows, SurgeConfig(n_clients=30, n_servers=2), [5]
    )
    _patched_feature_table(clean, surge_edges, surge_windows, [5], "log")
    pd.testing.assert_frame_equal(clean, snapshot)


def test_surge_day_recomputes_only_the_surge_windows(monkeypatch):
    # прямий лічильник замість секундоміра: повний перерахунок дня для кожного значення сітки
    # додав би len(windows) викликів на значення, а заплатка додає лише n_surges
    import specad.pipeline as pipeline

    calls = {"n": 0}
    original = pipeline.window_features

    def counting(*args, **kwargs):
        calls["n"] += 1
        return original(*args, **kwargs)

    monkeypatch.setattr(pipeline, "window_features", counting)
    edges, windows = background(100)
    sensitivity_table(
        edges, windows, scenarios=("S2",), n_bots_grid=(50, 100, 150), victim=VICTIM,
        n_positions=3, seeds=(0,), n_surges=5,
    )
    # чистий день (100) + на кожне з 3 значень сітки 5 вікон спалахів і 3 вікна атак = 124.
    # Повний перерахунок дня зі спалахами додав би ще по 95 вікон на значення сітки (409)
    assert calls["n"] <= len(windows) + 3 * 20, calls["n"]
