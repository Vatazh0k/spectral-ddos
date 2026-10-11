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
        "--dt-label", "30",
        "--metrics-dir", str(tmp_path / "metrics"),
        "--figures-dir", str(tmp_path / "figures"),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    table = pd.read_csv(tmp_path / "metrics" / "E1.csv")
    assert {"scenario", "n_bots", "detector", "recall", "n_star", "dt_label"} <= set(table.columns)
    assert len(table) == 2 * 2 * 4
    assert table["dt_label"].unique().tolist() == [30]
    assert (tmp_path / "figures" / "E1.pdf").exists()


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
