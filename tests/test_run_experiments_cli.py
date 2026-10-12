"""Прогін E1 та E4 через CLI на синтетичному фоні."""
import subprocess
import sys
from pathlib import Path

import pandas as pd

from tests.test_pipeline import background


def prepare(tmp_path):
    edges, windows = background(40)
    edges_path = tmp_path / "edges.parquet"
    windows_path = tmp_path / "windows.parquet"
    edges.to_parquet(edges_path, index=False)
    windows.to_parquet(windows_path, index=False)
    return edges_path, windows_path


def run_e4(tmp_path, edges_path, windows_path, dt_label: str) -> subprocess.CompletedProcess:
    cmd = [
        sys.executable, str(Path("scripts/run_experiments.py")),
        "--experiment", "E4",
        "--edges", str(edges_path),
        "--windows", str(windows_path),
        "--dt-label", dt_label,
        "--metrics-dir", str(tmp_path / "metrics"),
        "--figures-dir", str(tmp_path / "figures"),
    ]
    return subprocess.run(cmd, capture_output=True, text=True)


def test_e1_writes_metrics_and_figure(tmp_path):
    edges_path, windows_path = prepare(tmp_path)
    cmd = [
        sys.executable, str(Path("scripts/run_experiments.py")),
        "--experiment", "E1",
        "--edges", str(edges_path),
        "--windows", str(windows_path),
        "--victim", "192.168.10.50",
        "--scenarios", "S1,S2",
        "--n-bots-grid", "10,100",
        "--positions", "3",
        "--seeds", "0,1",
        "--dt-label", "30",
        "--metrics-dir", str(tmp_path / "metrics"),
        "--figures-dir", str(tmp_path / "figures"),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    table = pd.read_csv(tmp_path / "metrics" / "E1_w30.csv")
    assert {"scenario", "n_bots", "detector", "recall", "n_star", "dt_label"} <= set(table.columns)
    assert {"seed", "volume_ratio", "fpr_heldout", "fpr_all_windows", "k_effective"} <= set(table.columns)
    assert sorted(table["seed"].unique()) == [0, 1]
    # два сценарії × дві сітки N × шість детекторів × два seed-и з команди вище
    assert len(table) == 2 * 2 * 6 * 2
    assert table["dt_label"].unique().tolist() == [30]
    assert (tmp_path / "figures" / "E1_w30.pdf").exists()


def test_e2_writes_metrics_for_every_detector(tmp_path):
    # E2 і E3 дають головні числа роботи, тож їх шлях теж має бути під тестом
    from specad.injection import config_for
    from specad.ipaddr import ip_to_int
    from specad.pipeline import compute_feature_table, inject_many

    edges, windows = background(40)
    victim = ip_to_int("192.168.10.50")
    clean = compute_feature_table(edges, windows)
    cfg = config_for("S1", n_bots=200, victim=victim)
    attacked_edges, attacked_windows, labels = inject_many(edges, windows, cfg, positions=[30])
    attacked = compute_feature_table(attacked_edges, attacked_windows, labels=labels)
    clean_path = tmp_path / "clean.parquet"
    attacked_path = tmp_path / "attacked.parquet"
    clean.to_parquet(clean_path, index=False)
    attacked.to_parquet(attacked_path, index=False)

    cmd = [
        sys.executable, str(Path("scripts/run_experiments.py")),
        "--experiment", "E2",
        "--normal-features", str(clean_path),
        "--features", str(attacked_path),
        "--metrics-dir", str(tmp_path / "metrics"),
        "--figures-dir", str(tmp_path / "figures"),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    table = pd.read_csv(tmp_path / "metrics" / "E2.csv")
    assert table["detector"].tolist() == ["D1", "D2", "B1", "B2", "B3", "B4"]
    assert {"precision", "recall", "f1", "fpr_all_windows", "mean_delay_windows"} <= set(table.columns)
    assert (tmp_path / "figures" / "E2.pdf").exists()
    assert {"top1_accuracy", "top3_accuracy", "localized_windows"} <= set(table.columns)
    assert table["top1_accuracy"].iloc[0] == 1.0


def test_e3_covers_weight_ablations_and_leave_one_out(tmp_path):
    edges_path, windows_path = prepare(tmp_path)
    cmd = [
        sys.executable, str(Path("scripts/run_experiments.py")),
        "--experiment", "E3",
        "--edges", str(edges_path),
        "--windows", str(windows_path),
        "--victim", "192.168.10.50",
        "--scenarios", "S1",
        "--n-bots-grid", "10,100",
        "--positions", "3",
        "--dt-label", "30",
        "--metrics-dir", str(tmp_path / "metrics"),
        "--figures-dir", str(tmp_path / "figures"),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    table = pd.read_csv(tmp_path / "metrics" / "E3_w30.csv")
    assert set(table["ablation"]) == {"weight=bin", "weight=log", "weight=raw", "leave-one-out"}
    assert table["dt_label"].unique().tolist() == [30]
    assert (tmp_path / "figures" / "E3_w30.pdf").exists()


def test_e4_writes_cost_table_and_figure(tmp_path):
    edges_path, windows_path = prepare(tmp_path)
    cmd = [
        sys.executable, str(Path("scripts/run_experiments.py")),
        "--experiment", "E4",
        "--edges", str(edges_path),
        "--windows", str(windows_path),
        "--metrics-dir", str(tmp_path / "metrics"),
        "--figures-dir", str(tmp_path / "figures"),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    table = pd.read_csv(tmp_path / "metrics" / "E4.csv")
    assert len(table) == 40 and table["seconds"].min() > 0
    assert (tmp_path / "figures" / "E4.pdf").exists()


def test_window_length_label_goes_into_the_file_name(tmp_path):
    # інакше прогони для 10, 30 і 60 с затирали б один файл
    edges_path, windows_path = prepare(tmp_path)
    for dt_label in ("10", "60"):
        proc = run_e4(tmp_path, edges_path, windows_path, dt_label)
        assert proc.returncode == 0, proc.stderr
    names = sorted(path.name for path in (tmp_path / "metrics").iterdir())
    assert names == ["E4_w10.csv", "E4_w60.csv"]


def test_e3_figure_has_a_panel_per_scenario(tmp_path, monkeypatch):
    # S1, S2 і S4 при тому самому N — різні експерименти, тож їх не усереднюють в одну лінію
    from importlib.util import module_from_spec, spec_from_file_location

    script = Path(__file__).resolve().parents[1] / "scripts" / "run_experiments.py"
    spec = spec_from_file_location("run_experiments", script)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)

    figures = []
    real_subplots = module.plt.subplots

    def recording_subplots(*args, **kwargs):
        fig, axes = real_subplots(*args, **kwargs)
        figures.append(fig)
        return fig, axes

    monkeypatch.setattr(module.plt, "subplots", recording_subplots)
    rows = [
        {"scenario": scenario, "n_bots": n, "detector": "D1", "ablation": "weight=log", "recall": r}
        for scenario, r in (("S1", 1.0), ("S2", 0.0))
        for n in (10, 100)
    ]
    module.plot_e3(pd.DataFrame(rows), tmp_path / "e3.pdf")
    assert len(figures[0].axes) == 2
    assert [ax.get_title() for ax in figures[0].axes] == ["E3, сценарій S1", "E3, сценарій S2"]


def test_e1_figure_has_no_empty_panels(tmp_path):
    # кожен сценарій має власну типову інтенсивність, тож сітка «сценарії × інтенсивності»
    # була б майже порожньою
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    edges_path, windows_path = prepare(tmp_path)
    cmd = [
        sys.executable, str(Path("scripts/run_experiments.py")),
        "--experiment", "E1",
        "--edges", str(edges_path), "--windows", str(windows_path),
        "--victim", "192.168.10.50",
        "--scenarios", "S1,S2",
        "--n-bots-grid", "10,100",
        "--positions", "3", "--seeds", "0", "--dt-label", "30",
        "--metrics-dir", str(tmp_path / "metrics"),
        "--figures-dir", str(tmp_path / "figures"),
    ]
    assert subprocess.run(cmd, capture_output=True, text=True).returncode == 0
    table = pd.read_csv(tmp_path / "metrics" / "E1_w30.csv")
    conditions = table.groupby(["scenario", "volume_ratio"]).ngroups
    assert conditions == 2  # два сценарії зі своїми типовими інтенсивностями
    assert plt.get_fignums() == []


def load_script_module():
    from importlib.util import module_from_spec, spec_from_file_location

    script = Path(__file__).resolve().parents[1] / "scripts" / "run_experiments.py"
    spec = spec_from_file_location("run_experiments", script)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def e1_rows():
    return [
        {
            "scenario": scenario, "volume_ratio": ratio, "detector": detector, "n_bots": n,
            "seed": 0, "recall": 0.5, "n_star": 40.0, "fpr_heldout": fpr,
        }
        for scenario, ratio in (("S1", 1.0), ("S2", 0.2))
        for detector, fpr in (("D1", 0.0125), ("B1", 0.05))
        for n in (10, 100)
    ]


def test_plot_e1_draws_only_the_conditions_present_in_the_table(tmp_path, monkeypatch):
    # перевірка самого рисунка: тест вище дивиться лише на таблицю
    module = load_script_module()
    figures = []
    real_subplots = module.plt.subplots

    def recording_subplots(*args, **kwargs):
        fig, axes = real_subplots(*args, **kwargs)
        figures.append(fig)
        return fig, axes

    monkeypatch.setattr(module.plt, "subplots", recording_subplots)
    module.plot_e1(pd.DataFrame(e1_rows()), tmp_path / "e1.pdf")
    visible = [ax for ax in figures[0].axes if ax.axison]
    assert [ax.get_title() for ax in visible] == ["S1, інтенсивність ×1", "S2, інтенсивність ×0.2"]
    assert len(figures[0].axes) == 2  # жодної порожньої панелі


def test_plot_e1_legend_shows_the_actual_held_out_fpr(tmp_path, monkeypatch):
    # без цього читач порівнював би recall-и, не знаючи, при якому FPR вони виміряні
    module = load_script_module()
    figures = []
    real_subplots = module.plt.subplots

    def recording_subplots(*args, **kwargs):
        fig, axes = real_subplots(*args, **kwargs)
        figures.append(fig)
        return fig, axes

    monkeypatch.setattr(module.plt, "subplots", recording_subplots)
    module.plot_e1(pd.DataFrame(e1_rows()), tmp_path / "e1.pdf")
    labels = [text.get_text() for text in figures[0].axes[0].get_legend().get_texts()]
    assert "D1 (FPR 1.2%)" in labels
    assert "B1 (FPR 5.0%)" in labels


def test_e1_reports_benign_surge_false_alarms(tmp_path):
    edges_path, windows_path = prepare(tmp_path)
    cmd = [
        sys.executable, str(Path("scripts/run_experiments.py")),
        "--experiment", "E1",
        "--edges", str(edges_path), "--windows", str(windows_path),
        "--victim", "192.168.10.50",
        "--scenarios", "S2", "--n-bots-grid", "50",
        "--positions", "3", "--seeds", "0", "--surges", "4", "--dt-label", "30",
        "--metrics-dir", str(tmp_path / "metrics"),
        "--figures-dir", str(tmp_path / "figures"),
    ]
    assert subprocess.run(cmd, capture_output=True, text=True).returncode == 0
    table = pd.read_csv(tmp_path / "metrics" / "E1_w30.csv")
    assert table["surge_windows"].unique().tolist() == [4]
    assert (tmp_path / "figures" / "E1_w30.pdf").exists()
    assert (tmp_path / "figures" / "E1_w30_tradeoff.pdf").exists()


def test_e1_accepts_the_surge_shape_options_and_reports_auc(tmp_path):
    edges_path, windows_path = prepare(tmp_path)
    cmd = [
        sys.executable, str(Path("scripts/run_experiments.py")),
        "--experiment", "E1",
        "--edges", str(edges_path), "--windows", str(windows_path),
        "--victim", "192.168.10.50",
        "--scenarios", "S2", "--n-bots-grid", "50",
        "--positions", "3", "--seeds", "0", "--surges", "4",
        "--surge-servers", "2", "--surge-packets", "2", "--dt-label", "30",
        "--metrics-dir", str(tmp_path / "metrics"),
        "--figures-dir", str(tmp_path / "figures"),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    table = pd.read_csv(tmp_path / "metrics" / "E1_w30.csv")
    assert "auc_attack_vs_surge" in table.columns
    assert table["detector"].tolist()[-1] == "B4"


def tradeoff_rows():
    # у S1 усе виявляється, у S2 майже нічого: усереднення сценаріїв дало б безглузді 0.6
    return [
        {
            "scenario": scenario, "volume_ratio": ratio, "detector": detector, "n_bots": n,
            "seed": 0, "recall": recall, "surge_alarm_rate": alarm_rate, "surge_windows": 4,
        }
        for scenario, ratio, recall in (("S1", 1.0, 1.0), ("S2", 0.2, 0.2))
        for detector, alarm_rate in (("D1", 0.0), ("B1", 0.75))
        for n in (10, 100)
    ]


def test_plot_tradeoff_keeps_scenarios_apart(tmp_path, monkeypatch):
    module = load_script_module()
    figures = []
    real_subplots = module.plt.subplots

    def recording_subplots(*args, **kwargs):
        fig, axes = real_subplots(*args, **kwargs)
        figures.append(fig)
        return fig, axes

    monkeypatch.setattr(module.plt, "subplots", recording_subplots)
    path = tmp_path / "tradeoff.pdf"
    module.plot_tradeoff(pd.DataFrame(tradeoff_rows()), path)
    assert path.exists()
    visible = [ax for ax in figures[0].axes if ax.axison]
    assert [ax.get_title() for ax in visible] == ["S1, інтенсивність ×1", "S2, інтенсивність ×0.2"]
    assert len(figures[0].axes) == 2  # жодної порожньої панелі
    for ax, expected_recall in zip(visible, (1.0, 0.2)):
        for line in ax.get_lines():
            assert set(line.get_ydata()) == {expected_recall}
        assert {line.get_label() for line in ax.get_lines()} == {"D1", "B1"}


def test_plot_tradeoff_is_skipped_without_surge_data(tmp_path):
    module = load_script_module()
    rows = pd.DataFrame(tradeoff_rows())
    # без спалахів хибні тривоги на них не визначені, і рисунок нічого б не показував
    module.plot_tradeoff(rows.assign(surge_alarm_rate=float("nan")), tmp_path / "nan.pdf")
    module.plot_tradeoff(rows.drop(columns=["surge_alarm_rate"]), tmp_path / "missing.pdf")
    assert not (tmp_path / "nan.pdf").exists() and not (tmp_path / "missing.pdf").exists()


def test_e1_runs_the_coordinated_block_scenario_and_keeps_it_in_the_figures(tmp_path):
    edges_path, windows_path = prepare(tmp_path)
    cmd = [
        sys.executable, str(Path("scripts/run_experiments.py")),
        "--experiment", "E1",
        "--edges", str(edges_path), "--windows", str(windows_path),
        "--victim", "192.168.10.50",
        "--scenarios", "S1,S5", "--n-bots-grid", "50", "--block-sides", "4,8",
        "--positions", "3", "--seeds", "0", "--surges", "4", "--dt-label", "30",
        "--metrics-dir", str(tmp_path / "metrics"),
        "--figures-dir", str(tmp_path / "figures"),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    table = pd.read_csv(tmp_path / "metrics" / "E1_w30.csv")
    blocks = table[table["scenario"] == "S5"]
    # сітка S5 — це block_sides, а не n_bots_grid; локалізація для нього не визначена
    assert sorted(blocks["block_side"].unique()) == [4, 8]
    assert blocks["top1_accuracy"].isna().all() and blocks["volume_ratio"].isna().all()
    assert (table[table["scenario"] == "S1"]["block_side"] == 0).all()
    assert (tmp_path / "figures" / "E1_w30.pdf").exists()


def test_plots_keep_the_block_scenario_which_has_no_intensity(tmp_path, monkeypatch):
    # volume_ratio у S5 — NaN; groupby за замовчуванням відкинув би такі рядки,
    # і S5 мовчки зник би з обох рисунків
    module = load_script_module()
    figures = []
    real_subplots = module.plt.subplots

    def recording_subplots(*args, **kwargs):
        fig, axes = real_subplots(*args, **kwargs)
        figures.append(fig)
        return fig, axes

    monkeypatch.setattr(module.plt, "subplots", recording_subplots)
    rows = pd.DataFrame(tradeoff_rows() + e1_rows()).drop_duplicates(
        ["scenario", "volume_ratio", "detector", "n_bots"]
    )
    blocks = rows[rows["scenario"] == "S1"].assign(scenario="S5", volume_ratio=float("nan"))
    table = pd.concat([rows, blocks], ignore_index=True).assign(surge_alarm_rate=0.1, n_star=40.0)
    module.plot_e1(table, tmp_path / "e1.pdf")
    module.plot_tradeoff(table, tmp_path / "tradeoff.pdf")
    for fig in figures:
        titles = [ax.get_title() for ax in fig.axes if ax.axison]
        assert titles == ["S1, інтенсивність ×1", "S2, інтенсивність ×0.2", "S5, блок k×k"]
