#!/usr/bin/env python3
"""Етап 3: прогін експериментів E1–E4, метрики в CSV і рисунки в PDF.

Приклади:
    # E1: чутливість на синтетиці
    .venv/bin/python scripts/run_experiments.py --experiment E1 \
        --edges data/edges/monday_w30.parquet --windows data/windows/monday_w30.parquet \
        --victim 192.168.10.50

    # E2: реальні атаки, калібрування на понеділку
    .venv/bin/python scripts/run_experiments.py --experiment E2 \
        --normal-features results/features/monday_clean.parquet \
        --features results/features/friday_real.parquet

    # E3: абляції; E4: вартість
    .venv/bin/python scripts/run_experiments.py --experiment E3 \
        --edges data/edges/monday_w30.parquet --windows data/windows/monday_w30.parquet \
        --victim 192.168.10.50
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import pandas as pd  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from specad.experiments import (  # noqa: E402
    DETECTOR_SPECS,
    calibrate,
    cost_table,
    evaluate_on,
    leave_one_out_specs,
    sensitivity_table,
)
from specad.ipaddr import ip_to_int  # noqa: E402
from specad.pipeline import compute_feature_table  # noqa: E402


def plot_e1(table: pd.DataFrame, path: Path) -> None:
    scenarios = sorted(table["scenario"].unique())
    fig, axes = plt.subplots(1, len(scenarios), figsize=(5 * len(scenarios), 4), squeeze=False)
    for ax, scenario in zip(axes[0], scenarios):
        part = table[table["scenario"] == scenario]
        for detector in sorted(part["detector"].unique()):
            sub = part[part["detector"] == detector].sort_values("n_bots")
            ax.plot(sub["n_bots"], sub["recall"], marker="o", label=detector)
        n_star = float(part["n_star"].iloc[0])
        ax.axvline(n_star, color="gray", linestyle="--", label=f"N* ≈ {n_star:.0f}")
        ax.set_xscale("log")
        ax.set_xlabel("кількість джерел N")
        ax.set_ylabel("recall")
        ax.set_title(f"сценарій {scenario}")
        ax.set_ylim(-0.05, 1.05)
        ax.legend(fontsize=8)
    fig.tight_layout()
    fig.savefig(path)
    plt.close(fig)


def plot_bars(table: pd.DataFrame, column: str, path: Path, title: str) -> None:
    fig, ax = plt.subplots(figsize=(6, 4))
    ax.bar(table["detector"], table[column])
    ax.set_ylabel(column)
    ax.set_title(title)
    fig.tight_layout()
    fig.savefig(path)
    plt.close(fig)


def plot_e4(table: pd.DataFrame, path: Path) -> None:
    fig, ax = plt.subplots(figsize=(5, 4))
    ax.scatter(table["n_nodes"], table["seconds"] * 1000.0, s=12)
    ax.set_xlabel("вершин у вікні")
    ax.set_ylabel("мс на вікно")
    ax.set_title("вартість обчислення ознак")
    fig.tight_layout()
    fig.savefig(path)
    plt.close(fig)


def main() -> None:
    ap = argparse.ArgumentParser(description="прогін експериментів E1–E4")
    ap.add_argument("--experiment", required=True, choices=["E1", "E2", "E3", "E4"])
    ap.add_argument("--edges", default="")
    ap.add_argument("--windows", default="")
    ap.add_argument("--features", default="", help="ознаки дня з атаками (E2)")
    ap.add_argument("--normal-features", default="", help="чисті ознаки для калібрування (E2)")
    ap.add_argument("--victim", default="192.168.10.50")
    ap.add_argument("--scenarios", default="S1,S2,S3,S4")
    ap.add_argument("--n-bots-grid", default="1,10,50,100,500,2000")
    ap.add_argument("--positions", type=int, default=20)
    ap.add_argument("--weight", default="log", choices=["bin", "log", "raw"])
    ap.add_argument("--fpr-target", type=float, default=0.01)
    ap.add_argument("--metrics-dir", default="results/metrics")
    ap.add_argument("--figures-dir", default="results/figures")
    args = ap.parse_args()

    metrics_dir = Path(args.metrics_dir)
    figures_dir = Path(args.figures_dir)
    metrics_dir.mkdir(parents=True, exist_ok=True)
    figures_dir.mkdir(parents=True, exist_ok=True)
    csv_path = metrics_dir / f"{args.experiment}.csv"
    pdf_path = figures_dir / f"{args.experiment}.pdf"

    if args.experiment in {"E1", "E3", "E4"}:
        if not args.edges or not args.windows:
            raise SystemExit("для цього експерименту потрібні --edges і --windows")
        edges = pd.read_parquet(args.edges)
        windows = pd.read_parquet(args.windows)

    if args.experiment == "E1":
        table = sensitivity_table(
            edges,
            windows,
            scenarios=tuple(args.scenarios.split(",")),
            n_bots_grid=tuple(int(x) for x in args.n_bots_grid.split(",")),
            victim=ip_to_int(args.victim),
            n_positions=args.positions,
            weight=args.weight,
            fpr_target=args.fpr_target,
        )
        table.to_csv(csv_path, index=False)
        plot_e1(table, pdf_path)

    elif args.experiment == "E2":
        if not args.features or not args.normal_features:
            raise SystemExit("для E2 потрібні --features і --normal-features")
        normal = pd.read_parquet(args.normal_features)
        attacked = pd.read_parquet(args.features)
        rows = []
        for spec in DETECTOR_SPECS:
            det, thr = calibrate(normal, spec, args.fpr_target)
            rows.append(evaluate_on(attacked, spec, det, thr))
        table = pd.DataFrame(rows)
        table.to_csv(csv_path, index=False)
        plot_bars(table, "f1", pdf_path, "E2: реальні атаки CIC-IDS2017")

    elif args.experiment == "E3":
        victim = ip_to_int(args.victim)
        parts = []
        for weight in ("bin", "log", "raw"):
            part = sensitivity_table(
                edges,
                windows,
                scenarios=tuple(args.scenarios.split(",")),
                n_bots_grid=tuple(int(x) for x in args.n_bots_grid.split(",")),
                victim=victim,
                n_positions=args.positions,
                weight=weight,
                fpr_target=args.fpr_target,
            )
            part["ablation"] = f"weight={weight}"
            parts.append(part)
        loo = sensitivity_table(
            edges,
            windows,
            scenarios=tuple(args.scenarios.split(",")),
            n_bots_grid=tuple(int(x) for x in args.n_bots_grid.split(",")),
            victim=victim,
            n_positions=args.positions,
            weight=args.weight,
            fpr_target=args.fpr_target,
            specs=tuple(leave_one_out_specs(DETECTOR_SPECS[0])),
        )
        loo["ablation"] = "leave-one-out"
        parts.append(loo)
        table = pd.concat(parts, ignore_index=True)
        table.to_csv(csv_path, index=False)
        summary = table.groupby("detector", as_index=False)["recall"].mean()
        plot_bars(summary, "recall", pdf_path, "E3: абляції (середній recall)")

    else:  # E4
        table = cost_table(edges, weight=args.weight)
        table.to_csv(csv_path, index=False)
        plot_e4(table, pdf_path)

    print(f"готово: {csv_path}, {pdf_path}")


if __name__ == "__main__":
    main()
