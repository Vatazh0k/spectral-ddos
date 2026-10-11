"""Метрики рівня вікон, затримка виявлення та точність локалізації."""
import numpy as np

from specad.evaluate import detection_delay, episodes, localization_accuracy, window_metrics


def test_episodes_finds_contiguous_attack_runs():
    y = np.array([0, 1, 1, 0, 0, 1, 0, 1, 1, 1])
    assert episodes(y) == [(1, 2), (5, 5), (7, 9)]
    assert episodes(np.zeros(5, dtype=int)) == []


def test_window_metrics_on_a_handmade_case():
    # fp != fn і precision != recall: інакше переставлені місцями формули дали б
    # ті самі числа й тест нічого не зафіксував би
    y_true = np.array([0, 0, 1, 1, 1, 0, 0, 0])
    y_pred = np.array([0, 1, 1, 0, 0, 0, 0, 0])
    scores = np.array([0.1, 0.8, 0.9, 0.4, 0.35, 0.2, 0.05, 0.15])
    m = window_metrics(y_true, y_pred, scores)
    assert m["tp"] == 1 and m["fp"] == 1 and m["fn"] == 2 and m["tn"] == 4
    assert np.isclose(m["precision"], 0.5)  # 1 / (1 + 1)
    assert np.isclose(m["recall"], 1 / 3)  # 1 / (1 + 2)
    assert np.isclose(m["f1"], 0.4)  # гармонічне: 2PR/(P+R); середнє дало б 0.41667
    assert np.isclose(m["fpr"], 0.2)  # fp / (fp + tn), а не fp / усі вікна
    # жорсткі значення, бо інакше AUC можна було б порахувати по тривогах замість оцінок
    assert np.isclose(m["roc_auc"], 13 / 15)
    assert np.isclose(m["pr_auc"], 29 / 36)


def test_window_metrics_without_positives_returns_nan_aucs():
    y_true = np.zeros(5, dtype=int)
    m = window_metrics(y_true, np.zeros(5, dtype=int), np.linspace(0, 1, 5))
    assert np.isnan(m["roc_auc"]) and np.isnan(m["pr_auc"])
    assert m["precision"] == 0.0 and m["recall"] == 0.0


def test_detection_delay_counts_windows_from_episode_start():
    # чотири епізоди: затримки 0, 1, 3 (останнє вікно епізоду) і один пропущений,
    # попри тривогу одразу після нього. Різні затримки фіксують саме середнє:
    # сума дала б 4, максимум 3, медіана 1
    y_true = np.array([1, 1, 1, 0, 1, 1, 1, 0, 1, 1, 1, 1, 0, 1, 0])
    y_pred = np.array([1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 0, 1])
    d = detection_delay(y_true, y_pred)
    assert d["total_episodes"] == 4
    assert d["detected_episodes"] == 3
    assert np.isclose(d["mean_delay_windows"], 4 / 3)


def test_detection_delay_when_nothing_is_detected():
    d = detection_delay(np.array([0, 1, 1]), np.zeros(3, dtype=int))
    assert d["detected_episodes"] == 0 and np.isnan(d["mean_delay_windows"])


def test_localization_accuracy_uses_only_masked_windows():
    # у третьому рядку top1 відрізняється від top3[0] (інакше top1 можна було б брати
    # з top3), у другому жертва стоїть саме на третьому місці (інакше top3 можна було б
    # обрізати до двох), а останній рядок відкинутий маскою, хоч і був би влученням
    victim_true = np.array([7, 7, 7, 7, 7], dtype=np.uint32)
    top1 = np.array([7, 9, 5, 9, 7], dtype=np.uint32)
    top3 = [[7, 1, 2], [1, 2, 7], [1, 2, 3], [9, 1, 2], [7, 0, 0]]
    mask = np.array([True, True, True, True, False])
    acc = localization_accuracy(victim_true, top1, top3, mask)
    assert acc["n_windows"] == 4
    assert np.isclose(acc["top1_accuracy"], 0.25)
    assert np.isclose(acc["top3_accuracy"], 0.5)


def test_localization_accuracy_with_empty_mask():
    acc = localization_accuracy(
        np.array([7], dtype=np.uint32), np.array([7], dtype=np.uint32), [[7]], np.array([False])
    )
    assert acc["n_windows"] == 0 and np.isnan(acc["top1_accuracy"])
