"""Детектори без учителя: робастний z-score з EWMA та Isolation Forest."""
import numpy as np

from specad.detectors import (
    ENTROPY_COLUMNS,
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


def test_time_split_is_60_20_20_and_ordered():
    train, val, test = time_split(100)
    assert (train.start, train.stop) == (0, 60)
    assert (val.start, val.stop) == (60, 80)
    assert (test.start, test.stop) == (80, 100)
