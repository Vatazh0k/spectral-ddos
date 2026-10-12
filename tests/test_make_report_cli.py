"""Скрипт звіту збирає таблиці розділу 4 з CSV експериментів."""
import subprocess
import sys
from pathlib import Path

import pandas as pd

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "make_report.py"


def write_e1(path: Path) -> None:
    rows = []
    for scenario in ("S2", "S5"):
        for n_bots in (12, 100):
            for detector, auc, recall in (("D1", 0.99, 1.0), ("B4", 0.20, 0.05)):
                for seed in (0, 1):
                    rows.append(
                        {
                            "scenario": scenario,
                            "n_bots": n_bots,
                            "block_side": n_bots if scenario == "S5" else 0,
                            "seed": seed,
                            "detector": detector,
                            "recall": recall,
                            "auc_attack_vs_surge": auc,
                            "surge_alarm_rate": 0.05,
                            "fpr_heldout": 0.01,
                            "n_star": 40.0,
                            "k_effective": 3.3,
                            "dt_label": 30,
                        }
                    )
    pd.DataFrame(rows).to_csv(path, index=False)


def run_report(metrics: Path, out: Path) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(SCRIPT), "--metrics-dir", str(metrics), "--out", str(out)],
        capture_output=True,
        text=True,
    )


def test_report_builds_the_main_comparison(tmp_path):
    metrics = tmp_path / "metrics"
    metrics.mkdir()
    write_e1(metrics / "E1_w30.csv")
    out = tmp_path / "chapter4.md"
    proc = subprocess.run(
        [sys.executable, str(SCRIPT), "--metrics-dir", str(metrics), "--out", str(out)],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr
    text = out.read_text()
    # головне порівняння: AUC спектрального детектора проти лічильника степеня
    assert "D1 проти B4" in text
    assert "S5" in text and "S2" in text
    # числа беруться з файлу, а не вигадуються
    assert "0.99" in text and "0.20" in text
    # кожна таблиця посилається на джерело
    assert "E1_w30.csv" in text


def test_report_says_plainly_when_a_file_is_missing(tmp_path):
    metrics = tmp_path / "metrics"
    metrics.mkdir()
    out = tmp_path / "chapter4.md"
    proc = subprocess.run(
        [sys.executable, str(SCRIPT), "--metrics-dir", str(metrics), "--out", str(out)],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr
    text = out.read_text()
    # відсутній експеримент не вигадується і не ховається
    assert "E1" in text and ("немає" in text or "не знайдено" in text)


def test_every_section_says_plainly_when_its_experiment_was_not_run(tmp_path):
    # шлях «не прогнано» мусить працювати для кожного розділу, а не лише для E1
    metrics = tmp_path / "metrics"
    metrics.mkdir()
    out = tmp_path / "chapter4.md"
    proc = run_report(metrics, out)
    assert proc.returncode == 0, proc.stderr
    lines = out.read_text().splitlines()
    for prefix in ("E1", "E2", "E3", "E4"):
        assert any(prefix in line and "немає" in line for line in lines), prefix
    # жодної вигаданої таблиці
    assert not any(line.startswith("|") for line in lines)


def test_a_missing_metrics_directory_is_reported_not_a_crash(tmp_path):
    out = tmp_path / "nested" / "chapter4.md"
    proc = run_report(tmp_path / "no_such_dir", out)
    assert proc.returncode == 0, proc.stderr
    assert "немає" in out.read_text()


def write_other_experiments(metrics: Path) -> None:
    pd.DataFrame(
        {
            "detector": ["D1", "B4"],
            "precision": [0.91, 0.40],
            "recall": [0.87, 0.31],
            "f1": [0.89, 0.35],
            "fpr_all_windows": [0.02, 0.03],
            "mean_delay_windows": [1.5, 4.0],
            "top1_accuracy": [0.77, float("nan")],
            "top3_accuracy": [0.93, float("nan")],
        }
    ).to_csv(metrics / "E2_w30.csv", index=False)
    pd.DataFrame(
        {
            "scenario": ["S1", "S1", "S1", "S1"],
            "n_bots": [10, 100, 10, 100],
            "ablation": ["weight=bin", "weight=bin", "weight=log", "weight=log"],
            "detector": ["D1"] * 4,
            "recall": [0.10, 0.50, 0.30, 0.90],
        }
    ).to_csv(metrics / "E3_w30.csv", index=False)
    pd.DataFrame(
        {
            "window_id": [0, 1, 2, 3],
            "n_nodes": [100, 200, 300, 400],
            "n_edges": [150, 250, 350, 450],
            "seconds": [0.0011, 0.0022, 0.0033, 0.0044],
        }
    ).to_csv(metrics / "E4_w30.csv", index=False)


def test_every_section_is_built_from_its_own_file(tmp_path):
    metrics = tmp_path / "metrics"
    metrics.mkdir()
    write_e1(metrics / "E1_w30.csv")
    write_other_experiments(metrics)
    out = tmp_path / "chapter4.md"
    proc = run_report(metrics, out)
    assert proc.returncode == 0, proc.stderr
    text = out.read_text()
    for name in ("E1_w30.csv", "E2_w30.csv", "E3_w30.csv", "E4_w30.csv"):
        assert f"`{name}`" in text
    assert "0.910" in text  # E2: precision D1
    assert "0.77" in text  # E2: точність локалізації
    assert "0.0011" in text and "0.0044" in text  # E4: мінімум і максимум часу на вікно
    # ні E2, ні E3, ні E4 не названі «не прогнаними»
    assert "Результатів E2" not in text and "Результатів E3" not in text
    assert "Результатів E4" not in text


def test_recall_curve_keeps_the_spread_over_seeds(tmp_path):
    metrics = tmp_path / "metrics"
    metrics.mkdir()
    rows = [
        {"scenario": "S1", "n_bots": 10, "detector": "D1", "seed": seed, "recall": recall}
        for seed, recall in ((0, 0.25), (1, 0.50), (2, 0.75))
    ]
    pd.DataFrame(rows).to_csv(metrics / "E1_w30.csv", index=False)
    out = tmp_path / "chapter4.md"
    assert run_report(metrics, out).returncode == 0
    text = out.read_text()
    # середнє, мінімум і максимум за seed-ами, а не одне число
    assert "0.500" in text and "0.250" in text and "0.750" in text


def test_intensities_and_scenarios_are_never_averaged_together(tmp_path):
    # у plot_e1 це правило записано явно: різні інтенсивності — різні експерименти
    metrics = tmp_path / "metrics"
    metrics.mkdir()
    rows = [
        {"scenario": "S1", "n_bots": 10, "detector": "D1", "seed": 0, "volume_ratio": ratio, "recall": recall}
        for ratio, recall in ((0.5, 0.111), (2.0, 0.999))
    ]
    pd.DataFrame(rows).to_csv(metrics / "E1_w30.csv", index=False)
    out = tmp_path / "chapter4.md"
    assert run_report(metrics, out).returncode == 0
    text = out.read_text()
    assert "0.111" in text and "0.999" in text
    assert "0.555" not in text  # середнє двох різних експериментів


def test_all_files_of_an_experiment_are_reported_not_just_the_first_one(tmp_path):
    # E1_w10 < E1_w30 за алфавітом: «перший файл» мовчки підмінив би основний прогін абляцією
    metrics = tmp_path / "metrics"
    metrics.mkdir()
    for dt, auc in ((10, 0.111), (30, 0.777), (60, 0.333)):
        frame = pd.DataFrame(
            {
                "scenario": ["S1", "S1"],
                "detector": ["D1", "B4"],
                "recall": [1.0, 0.5],
                "auc_attack_vs_surge": [auc, auc / 2],
            }
        )
        frame.to_csv(metrics / f"E1_w{dt}.csv", index=False)
    out = tmp_path / "chapter4.md"
    assert run_report(metrics, out).returncode == 0
    text = out.read_text()
    for name in ("E1_w10.csv", "E1_w30.csv", "E1_w60.csv"):
        assert name in text
    assert "0.111" in text and "0.777" in text and "0.333" in text


def test_a_longer_prefix_is_not_mistaken_for_the_experiment(tmp_path):
    # E10.csv не є E1, а E1_w30_tradeoff.csv, якби він існував, не є окремим прогоном E1
    metrics = tmp_path / "metrics"
    metrics.mkdir()
    pd.DataFrame({"x": [1]}).to_csv(metrics / "E10.csv", index=False)
    out = tmp_path / "chapter4.md"
    assert run_report(metrics, out).returncode == 0
    text = out.read_text()
    assert "E10.csv" not in text


def test_a_csv_with_unexpected_columns_does_not_crash_the_report(tmp_path):
    # старий прогін або чужий експеримент: колонок, які очікує скрипт, немає
    metrics = tmp_path / "metrics"
    metrics.mkdir()
    for name in ("E1_w30.csv", "E2_w30.csv", "E3_w30.csv", "E4_w30.csv"):
        pd.DataFrame({"foo": [1, 2], "bar": ["a", "b"]}).to_csv(metrics / name, index=False)
    out = tmp_path / "chapter4.md"
    proc = run_report(metrics, out)
    assert proc.returncode == 0, proc.stderr
    text = out.read_text()
    # скрипт каже, чого бракує, а не мовчить і не вигадує
    for name in ("E1_w30.csv", "E2_w30.csv", "E3_w30.csv", "E4_w30.csv"):
        assert f"`{name}`" in text
    assert "detector" in text and "seconds" in text


def test_an_older_e1_without_the_newer_columns_still_gives_what_it_can(tmp_path):
    # старий E1 не знав auc_attack_vs_surge, seed, n_star: recall-таблиця будується,
    # а відсутнє названо прямо
    metrics = tmp_path / "metrics"
    metrics.mkdir()
    pd.DataFrame(
        {
            "scenario": ["S1", "S1"],
            "n_bots": [10, 100],
            "detector": ["D1", "B4"],
            "recall": [0.42, 0.13],
        }
    ).to_csv(metrics / "E1_w30.csv", index=False)
    out = tmp_path / "chapter4.md"
    proc = run_report(metrics, out)
    assert proc.returncode == 0, proc.stderr
    text = out.read_text()
    assert "0.420" in text and "0.130" in text
    assert "auc_attack_vs_surge" in text  # названо як відсутнє
    assert "n_star" in text


def test_an_empty_or_unreadable_csv_is_reported_not_a_crash(tmp_path):
    metrics = tmp_path / "metrics"
    metrics.mkdir()
    (metrics / "E1_w30.csv").write_text("")  # зовсім порожній файл
    (metrics / "E2_w30.csv").write_text("detector,recall\n")  # лише заголовок
    (metrics / "E3_w30.csv").write_bytes(b"\xff\xfe\x00garbage\x00")
    out = tmp_path / "chapter4.md"
    proc = run_report(metrics, out)
    assert proc.returncode == 0, proc.stderr
    text = out.read_text()
    assert "E1_w30.csv" in text and "E2_w30.csv" in text and "E3_w30.csv" in text


def test_not_a_number_is_shown_as_a_dash_and_values_are_not_invented(tmp_path):
    metrics = tmp_path / "metrics"
    metrics.mkdir()
    rows = [
        {"scenario": "S5", "n_bots": 12, "detector": d, "seed": 0, "recall": 1.0,
         "auc_attack_vs_surge": float("nan"), "n_star": float("nan")}
        for d in ("D1", "B4")
    ]
    pd.DataFrame(rows).to_csv(metrics / "E1_w30.csv", index=False)
    out = tmp_path / "chapter4.md"
    assert run_report(metrics, out).returncode == 0
    text = out.read_text()
    assert "nan" not in text.lower()
    assert "—" in text


def test_report_puts_the_empirical_threshold_next_to_n_star(tmp_path):
    metrics = tmp_path / "metrics"
    metrics.mkdir()
    rows = []
    for n_bots, recall in ((10, 0.1), (20, 0.4), (40, 0.6), (80, 0.95)):
        for seed in (0, 1):
            rows.append(
                {
                    "scenario": "S2",
                    "n_bots": n_bots,
                    "seed": seed,
                    "detector": "D1",
                    "recall": recall,
                    "n_star": 45.0,
                    "k_effective": 3.3,
                    "auc_attack_vs_surge": 0.9,
                    "fpr_heldout": 0.01,
                }
            )
    pd.DataFrame(rows).to_csv(metrics / "E1_w30.csv", index=False)
    out = tmp_path / "chapter4.md"
    proc = subprocess.run(
        [sys.executable, str(SCRIPT), "--metrics-dir", str(metrics), "--out", str(out)],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr
    text = out.read_text()
    assert "n_recall50" in text and "n_recall90" in text
    # recall досягає 0.5 на N = 40 і 0.9 на N = 80
    assert "40" in text and "80" in text


def n_star_rows(text: str) -> dict[tuple[str, ...], dict[str, str]]:
    """Рядки таблиці N* звіту: ключ — значення колонок до `n_star`, зокрема сценарій і детектор."""
    lines = text.splitlines()
    start = next(i for i, line in enumerate(lines) if line.startswith("### Теоретичний поріг N*"))
    table = []
    for line in lines[start + 1 :]:
        if line.startswith("|"):
            table.append([cell.strip() for cell in line.strip("|").split("|")])
        elif table:
            break
    header, body = table[0], table[2:]
    index = header.index("n_star")
    return {tuple(row[:index]): dict(zip(header, row)) for row in body}


def write_curves(path: Path, curves: dict[tuple[str, str], dict[int, list[float]]]) -> None:
    """E1 із кривими recall: {(сценарій, детектор): {N: recall за seed-ами}}."""
    rows = []
    for (scenario, detector), curve in curves.items():
        for n_bots, recalls in curve.items():
            for seed, recall in enumerate(recalls):
                rows.append(
                    {
                        "scenario": scenario,
                        "n_bots": n_bots,
                        "seed": seed,
                        "detector": detector,
                        "recall": recall,
                        "n_star": 45.0 if scenario != "S5" else float("nan"),
                        "k_effective": 3.3,
                    }
                )
    pd.DataFrame(rows).to_csv(path, index=False)


def test_empirical_thresholds_are_the_smallest_n_that_reaches_the_level_per_scenario_and_detector(
    tmp_path,
):
    metrics = tmp_path / "metrics"
    metrics.mkdir()
    write_curves(
        metrics / "E1_w30.csv",
        {
            # середнє за seed-ами: 0.1, 0.4, 0.6, 0.95 -> 0.5 на 40, 0.9 на 80
            ("S2", "D1"): {10: [0.0, 0.2], 20: [0.4, 0.4], 40: [0.5, 0.7], 80: [1.0, 0.9]},
            # той самий сценарій, інший детектор: пороги не змішуються з D1
            ("S2", "B4"): {10: [0.0, 0.0], 20: [0.0, 0.1], 40: [0.2, 0.2], 80: [0.3, 0.3]},
            # інший сценарій: 0.5 уже на найменшому N, 0.9 не досягається ніде
            ("S1", "D1"): {10: [0.6, 0.6], 20: [0.8, 0.8], 40: [0.85, 0.85], 80: [0.8, 0.8]},
        },
    )
    out = tmp_path / "chapter4.md"
    proc = run_report(metrics, out)
    assert proc.returncode == 0, proc.stderr
    rows = n_star_rows(out.read_text())
    assert set(rows) == {("S2", "D1"), ("S2", "B4"), ("S1", "D1")}
    assert (rows["S2", "D1"]["n_recall50"], rows["S2", "D1"]["n_recall90"]) == ("40.000", "80.000")
    # B4 не досягає жодного рівня: прочерк, а не 0 і не NaN
    assert (rows["S2", "B4"]["n_recall50"], rows["S2", "B4"]["n_recall90"]) == ("—", "—")
    assert (rows["S1", "D1"]["n_recall50"], rows["S1", "D1"]["n_recall90"]) == ("10.000", "—")


def test_empirical_threshold_is_the_first_crossing_of_the_seed_averaged_curve(tmp_path):
    metrics = tmp_path / "metrics"
    metrics.mkdir()
    write_curves(
        metrics / "E1_w30.csv",
        {
            # у seed 0 recall 1.0 вже на N = 20, але середнє за seed-ами (1.0 + 0.0) / 2 = 0.5:
            # рівень досягнуто саме тут. Крива не монотонна: на 40 середнє падає до 0.3,
            # на 80 — знову 0.95, але поріг — перший перетин, а не останній
            ("S2", "D1"): {10: [0.0, 0.0], 20: [1.0, 0.0], 40: [0.3, 0.3], 80: [1.0, 0.9]},
        },
    )
    out = tmp_path / "chapter4.md"
    assert run_report(metrics, out).returncode == 0
    row = n_star_rows(out.read_text())["S2", "D1"]
    assert (row["n_recall50"], row["n_recall90"]) == ("20.000", "80.000")


def test_a_curve_exactly_on_the_level_counts_as_reaching_it_despite_float_rounding(tmp_path):
    # середнє (0.9, 1.0, 1.0, 0.7) дорівнює 0.9, а в float виходить 0.8999999999999999;
    # так само (4/12, 8/12, 8/12, 4/12) дає 0.49999999999999994 замість 0.5
    metrics = tmp_path / "metrics"
    metrics.mkdir()
    write_curves(
        metrics / "E1_w30.csv",
        {
            ("S2", "D1"): {
                10: [4 / 12, 8 / 12, 8 / 12, 4 / 12],
                20: [0.9, 1.0, 1.0, 0.7],
                40: [1.0, 1.0, 1.0, 1.0],
            },
        },
    )
    assert pd.Series([0.9, 1.0, 1.0, 0.7]).mean() < 0.9  # умова тесту: float справді підводить
    out = tmp_path / "chapter4.md"
    assert run_report(metrics, out).returncode == 0
    row = n_star_rows(out.read_text())["S2", "D1"]
    assert (row["n_recall50"], row["n_recall90"]) == ("10.000", "20.000")


def test_block_scenario_gets_empirical_thresholds_without_a_theoretical_one(tmp_path):
    # у S5 N* не визначений (немає єдиної жертви), але емпіричний поріг за стороною блоку є
    metrics = tmp_path / "metrics"
    metrics.mkdir()
    write_curves(
        metrics / "E1_w30.csv",
        {("S5", "D1"): {6: [0.0, 0.0], 12: [0.5, 0.5], 24: [1.0, 1.0]}},
    )
    out = tmp_path / "chapter4.md"
    assert run_report(metrics, out).returncode == 0
    row = n_star_rows(out.read_text())["S5", "D1"]
    assert row["n_star"] == "—"
    assert (row["n_recall50"], row["n_recall90"]) == ("12.000", "24.000")


def test_n_star_table_without_recall_says_why_the_thresholds_are_missing(tmp_path):
    metrics = tmp_path / "metrics"
    metrics.mkdir()
    pd.DataFrame(
        {"scenario": ["S2", "S2"], "n_bots": [10, 100], "detector": ["D1", "D1"],
         "n_star": [45.0, 45.0], "k_effective": [3.3, 3.3]}
    ).to_csv(metrics / "E1_w30.csv", index=False)
    out = tmp_path / "chapter4.md"
    proc = run_report(metrics, out)
    assert proc.returncode == 0, proc.stderr
    text = out.read_text()
    assert "45.000" in text  # N* лишається
    section = text[text.index("### Теоретичний поріг N*") :]
    assert "`recall`" in section and "не обчислено" in section
