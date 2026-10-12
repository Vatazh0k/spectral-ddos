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
    assert ENTROPY_COLUMNS == ("entropy_nodes",)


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
