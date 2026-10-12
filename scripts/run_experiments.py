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
from functools import partial
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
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


def panel_conditions(table: pd.DataFrame) -> list[tuple[str, float]]:
    """Пари (сценарій, інтенсивність), по одній панелі на кожну.

    У S5 інтенсивності немає (volume_ratio = NaN), а groupby за замовчуванням відкидає ключі
    з NaN: S5 мовчки зник би з усіх рисунків, тож пари беруться без groupby.
    """
    keys = table[["scenario", "volume_ratio"]].drop_duplicates()
    pairs = [(str(scenario), float(ratio)) for scenario, ratio in keys.itertuples(index=False)]
    return sorted(pairs, key=lambda c: (c[0], -np.inf if np.isnan(c[1]) else c[1]))


def panel_rows(table: pd.DataFrame, scenario: str, ratio: float) -> pd.DataFrame:
    """Рядки таблиці однієї панелі; NaN-інтенсивність порівнюється як NaN, а не через ==."""
    same = table["volume_ratio"].isna() if np.isnan(ratio) else table["volume_ratio"] == ratio
    return table[(table["scenario"] == scenario) & same]


def panel_title(scenario: str, ratio: float) -> str:
    return f"{scenario}, блок k×k" if np.isnan(ratio) else f"{scenario}, інтенсивність ×{ratio:g}"


def plot_e1(table: pd.DataFrame, path: Path) -> None:
    """Криві recall(N): по одній панелі на кожну наявну пару (сценарій, інтенсивність).

    Сітка «усі сценарії × усі інтенсивності» була б майже порожньою, бо кожен сценарій має
    власну типову інтенсивність. У легенді стоїть фактична частка хибних тривог на
    відкладеній частині: без неї читач порівнював би recall-и при різних FPR.
    """
    conditions = panel_conditions(table)
    columns = min(len(conditions), 3) or 1
    rows = (len(conditions) + columns - 1) // columns
    fig, axes = plt.subplots(rows, columns, figsize=(5 * columns, 4 * rows), squeeze=False)
    flat = [ax for row in axes for ax in row]
    for ax, (scenario, ratio) in zip(flat, conditions):
        part = panel_rows(table, scenario, ratio)
        for detector in sorted(part["detector"].unique()):
            sub = part[part["detector"] == detector]
            stats = sub.groupby("n_bots")["recall"].agg(["mean", "min", "max"]).sort_index()
            fpr = float(sub["fpr_heldout"].iloc[0])
            ax.plot(stats.index, stats["mean"], marker="o", label=f"{detector} (FPR {fpr:.1%})")
            if sub["seed"].nunique() > 1:
                ax.fill_between(stats.index, stats["min"], stats["max"], alpha=0.15)
        n_star = float(part["n_star"].iloc[0])
        if np.isfinite(n_star) and n_star > 0:
            ax.axvline(n_star, color="gray", linestyle="--", label=f"N* ≈ {n_star:.0f}")
        ax.set_xscale("log")
        ax.set_xlabel("сторона блоку k" if np.isnan(ratio) else "кількість джерел N")
        ax.set_ylabel("recall")
        ax.set_title(panel_title(scenario, ratio))
        ax.set_ylim(-0.05, 1.05)
        ax.legend(fontsize=8)
    for ax in flat[len(conditions):]:
        ax.set_axis_off()
    fig.tight_layout()
    fig.savefig(path)
    plt.close(fig)


def plot_tradeoff(table: pd.DataFrame, path: Path) -> None:
    """Recall на атаках проти частки хибних тривог на доброякісних спалахах.

    Це і є вирішальне порівняння: лічильники обсягу й степеня реагують і на атаку, і на
    наплив клієнтів, а спектральні ознаки мусять відрізняти концентрацію від обсягу. Точка
    ближче до лівого верхнього кута краща. Панель на кожну пару (сценарій, інтенсивність):
    recall різних сценаріїв при однаковому N не можна усереднювати, бо це різні експерименти.
    """
    if "surge_alarm_rate" not in table.columns or table["surge_alarm_rate"].isna().all():
        return
    conditions = panel_conditions(table)
    columns = min(len(conditions), 3) or 1
    rows = (len(conditions) + columns - 1) // columns
    fig, axes = plt.subplots(rows, columns, figsize=(5 * columns, 5 * rows), squeeze=False)
    flat = [ax for row in axes for ax in row]
    for ax, (scenario, ratio) in zip(flat, conditions):
        part = panel_rows(table, scenario, ratio)
        for detector in sorted(part["detector"].unique()):
            sub = part[part["detector"] == detector]
            stats = sub.groupby("n_bots")[["recall", "surge_alarm_rate"]].mean().sort_index()
            ax.plot(stats["surge_alarm_rate"], stats["recall"], marker="o", label=detector)
            for n_bots, row in stats.iterrows():
                name = "k" if np.isnan(ratio) else "N"
                ax.annotate(f"{name}={n_bots}", (row["surge_alarm_rate"], row["recall"]), fontsize=7)
        ax.set_xlabel("хибні тривоги на доброякісних спалахах")
        ax.set_ylabel("recall на атаках")
        ax.set_title(panel_title(scenario, ratio))
        ax.set_xlim(-0.05, 1.05)
        ax.set_ylim(-0.05, 1.05)
        ax.legend(fontsize=8)
    for ax in flat[len(conditions):]:
        ax.set_axis_off()
    fig.suptitle("Концентрація проти обсягу")
    fig.tight_layout()
    fig.savefig(path)
    plt.close(fig)


def plot_bars(table: pd.DataFrame, path: Path, *, column: str, title: str) -> None:
    fig, ax = plt.subplots(figsize=(6, 4))
    ax.bar(table["detector"], table[column])
    ax.set_ylabel(column)
    ax.set_title(title)
    fig.tight_layout()
    fig.savefig(path)
    plt.close(fig)


def plot_e3(table: pd.DataFrame, path: Path) -> None:
    """Абляції: криві recall(N), стовпець на сценарій, лінія на абляцію.

    Сценарії не усереднюються: S1 (об'ємний флуд), S2 (прихований) і S4 (підроблені
    адреси) при тому самому N — це різні експерименти, а S3 взагалі має одне джерело.
    Для абляцій ваг показуємо основний детектор D1, для leave-one-out — його варіанти.
    """
    shown = table[(table["detector"] == "D1") | (table["ablation"] == "leave-one-out")]
    scenarios = sorted(shown["scenario"].unique())
    fig, axes = plt.subplots(1, len(scenarios), figsize=(5 * len(scenarios), 4.5), squeeze=False)
    for ax, scenario in zip(axes[0], scenarios):
        part = shown[shown["scenario"] == scenario]
        for (ablation, detector), group in part.groupby(["ablation", "detector"]):
            curve = group.groupby("n_bots", as_index=False)["recall"].mean()
            label = detector if ablation == "leave-one-out" else ablation
            ax.plot(curve["n_bots"], curve["recall"], marker="o", label=label)
        ax.set_xscale("log")
        ax.set_xlabel("кількість джерел N")
        ax.set_ylabel("recall")
        ax.set_title(f"E3, сценарій {scenario}")
        ax.set_ylim(-0.05, 1.05)
        ax.legend(fontsize=8)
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
    ap.add_argument("--scenarios", default="S1,S2,S3,S4,S5")
    ap.add_argument("--n-bots-grid", default="1,10,50,100,500,2000")
    ap.add_argument("--positions", type=int, default=20)
    ap.add_argument("--seeds", default="0,1,2", help="seed-и для повторів кожної конфігурації")
    ap.add_argument(
        "--volume-ratios",
        default="",
        help="перелік інтенсивностей у частках медіани вікна; порожньо — типова для сценарію",
    )
    ap.add_argument(
        "--surges",
        type=int,
        default=0,
        help="скільком вікнам додати доброякісний спалах (flash crowd) для порівняння "
        "спектральних ознак із лічильниками обсягу",
    )
    ap.add_argument(
        "--surge-servers",
        type=int,
        default=0,
        help="скільки серверів фону приймають спалах (0 — n_bots // 20)",
    )
    ap.add_argument("--surge-packets", type=int, default=3, help="пакетів на клієнта у спалаху")
    ap.add_argument(
        "--block-sides",
        default="6,8,12,16,24",
        help="сторони щільного блоку для сценарію S5 (k джерел × k цілей)",
    )
    ap.add_argument("--weight", default="log", choices=["bin", "log", "raw"])
    ap.add_argument("--fpr-target", type=float, default=0.01)
    ap.add_argument(
        "--dt-label",
        default="",
        help="позначка довжини вікна у вихідних таблицях (10, 30, 60): абляція за Δt "
        "робиться окремими прогонами над ребрами відповідної довжини",
    )
    ap.add_argument("--metrics-dir", default="results/metrics")
    ap.add_argument("--figures-dir", default="results/figures")
    args = ap.parse_args()

    block_sides = tuple(int(x) for x in args.block_sides.split(","))
    metrics_dir = Path(args.metrics_dir)
    figures_dir = Path(args.figures_dir)
    metrics_dir.mkdir(parents=True, exist_ok=True)
    figures_dir.mkdir(parents=True, exist_ok=True)
    # довжина вікна — частина імені: інакше прогони для 10, 30 і 60 с затирали б один файл
    suffix = f"_w{args.dt_label}" if args.dt_label else ""
    csv_path = metrics_dir / f"{args.experiment}{suffix}.csv"
    pdf_path = figures_dir / f"{args.experiment}{suffix}.pdf"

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
            seeds=tuple(int(x) for x in args.seeds.split(",")),
            volume_ratios=(
                tuple(float(x) for x in args.volume_ratios.split(","))
                if args.volume_ratios
                else (None,)
            ),
            victim=ip_to_int(args.victim),
            n_positions=args.positions,
            weight=args.weight,
            fpr_target=args.fpr_target,
            n_surges=args.surges,
            surge_servers=args.surge_servers,
            surge_packets=args.surge_packets,
            block_sides=block_sides,
        )
        draw = plot_e1

    elif args.experiment == "E2":
        if not args.features or not args.normal_features:
            raise SystemExit("для E2 потрібні --features і --normal-features")
        normal = pd.read_parquet(args.normal_features)
        attacked = pd.read_parquet(args.features)
        rows = []
        for spec in DETECTOR_SPECS:
            det, thr = calibrate(normal, spec, args.fpr_target)
            rows.append(evaluate_on(attacked, spec, det, thr, victim=ip_to_int(args.victim)))
        table = pd.DataFrame(rows)
        draw = partial(plot_bars, column="f1", title="E2: реальні атаки CIC-IDS2017")

    elif args.experiment == "E3":
        victim = ip_to_int(args.victim)
        parts = []
        for weight in ("bin", "log", "raw"):
            part = sensitivity_table(
                edges,
                windows,
                scenarios=tuple(args.scenarios.split(",")),
                n_bots_grid=tuple(int(x) for x in args.n_bots_grid.split(",")),
                seeds=tuple(int(x) for x in args.seeds.split(",")),
                volume_ratios=(
                    tuple(float(x) for x in args.volume_ratios.split(","))
                    if args.volume_ratios
                    else (None,)
                ),
                victim=victim,
                n_positions=args.positions,
                weight=weight,
                fpr_target=args.fpr_target,
                n_surges=args.surges,
                surge_servers=args.surge_servers,
                surge_packets=args.surge_packets,
                block_sides=block_sides,
            )
            part["ablation"] = f"weight={weight}"
            parts.append(part)
        loo = sensitivity_table(
            edges,
            windows,
            scenarios=tuple(args.scenarios.split(",")),
            n_bots_grid=tuple(int(x) for x in args.n_bots_grid.split(",")),
            seeds=tuple(int(x) for x in args.seeds.split(",")),
            volume_ratios=(
                tuple(float(x) for x in args.volume_ratios.split(","))
                if args.volume_ratios
                else (None,)
            ),
            victim=victim,
            n_positions=args.positions,
            weight=args.weight,
            fpr_target=args.fpr_target,
            specs=tuple(leave_one_out_specs(DETECTOR_SPECS[0])),
            n_surges=args.surges,
            surge_servers=args.surge_servers,
            surge_packets=args.surge_packets,
            block_sides=block_sides,
        )
        loo["ablation"] = "leave-one-out"
        parts.append(loo)
        table = pd.concat(parts, ignore_index=True)
        draw = plot_e3

    else:  # E4
        table = cost_table(edges, weight=args.weight)
        draw = plot_e4

    table["dt_label"] = args.dt_label
    table.to_csv(csv_path, index=False)
    draw(table, pdf_path)
    if args.experiment == "E1":
        plot_tradeoff(table, figures_dir / f"E1{suffix}_tradeoff.pdf")
    print(f"готово: {csv_path}, {pdf_path}")


if __name__ == "__main__":
    main()
