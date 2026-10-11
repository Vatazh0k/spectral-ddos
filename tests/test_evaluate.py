"""Метрики рівня вікон, затримка виявлення та точність локалізації."""
import numpy as np

from specad.evaluate import detection_delay, episodes, localization_accuracy, window_metrics


def test_episodes_finds_contiguous_attack_runs():
    y = np.array([0, 1, 1, 0, 0, 1, 0, 1, 1, 1])
    assert episodes(y) == [(1, 2), (5, 5), (7, 9)]
    assert episodes(np.zeros(5, dtype=int)) == []


def test_window_metrics_on_a_handmade_case():
    y_true = np.array([0, 0, 1, 1, 0, 0])
    y_pred = np.array([0, 1, 1, 0, 0, 0])
    scores = np.array([0.1, 0.8, 0.9, 0.4, 0.2, 0.1])
    m = window_metrics(y_true, y_pred, scores)
    assert m["tp"] == 1 and m["fp"] == 1 and m["fn"] == 1 and m["tn"] == 3
    assert np.isclose(m["precision"], 0.5)
    assert np.isclose(m["recall"], 0.5)
    assert np.isclose(m["f1"], 0.5)
    assert np.isclose(m["fpr"], 0.25)
    assert 0.0 <= m["roc_auc"] <= 1.0 and 0.0 <= m["pr_auc"] <= 1.0


def test_window_metrics_without_positives_returns_nan_aucs():
    y_true = np.zeros(5, dtype=int)
    m = window_metrics(y_true, np.zeros(5, dtype=int), np.linspace(0, 1, 5))
    assert np.isnan(m["roc_auc"]) and np.isnan(m["pr_auc"])
    assert m["precision"] == 0.0 and m["recall"] == 0.0


def test_detection_delay_counts_windows_from_episode_start():
    y_true = np.array([0, 1, 1, 1, 0, 1, 1, 0])
    y_pred = np.array([0, 0, 1, 0, 0, 0, 0, 0])  # перший епізод — із затримкою 1, другий пропущено
    d = detection_delay(y_true, y_pred)
    assert d["total_episodes"] == 2
    assert d["detected_episodes"] == 1
    assert np.isclose(d["mean_delay_windows"], 1.0)


def test_detection_delay_when_nothing_is_detected():
    d = detection_delay(np.array([0, 1, 1]), np.zeros(3, dtype=int))
    assert d["detected_episodes"] == 0 and np.isnan(d["mean_delay_windows"])


def test_localization_accuracy_uses_only_masked_windows():
    victim_true = np.array([7, 7, 7, 7], dtype=np.uint32)
    top1 = np.array([7, 9, 7, 9], dtype=np.uint32)
    top3 = [[7, 1, 2], [9, 7, 2], [7, 3, 4], [9, 1, 2]]
    mask = np.array([True, True, True, False])
    acc = localization_accuracy(victim_true, top1, top3, mask)
    assert acc["n_windows"] == 3
    assert np.isclose(acc["top1_accuracy"], 2 / 3)
    assert np.isclose(acc["top3_accuracy"], 1.0)


def test_localization_accuracy_with_empty_mask():
    acc = localization_accuracy(
        np.array([7], dtype=np.uint32), np.array([7], dtype=np.uint32), [[7]], np.array([False])
    )
    assert acc["n_windows"] == 0 and np.isnan(acc["top1_accuracy"])
