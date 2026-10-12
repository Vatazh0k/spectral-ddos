#!/usr/bin/env python3
"""Перевірка зсуву часового поясу для розмітки CIC-IDS2017.

Приклад:
    .venv/bin/python scripts/check_timezone.py --day friday \
        --edges data/edges/friday_w30.parquet --windows data/windows/friday_w30.parquet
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

from specad.labels import CICIDS2017, estimate_tz_offset, victim_packet_rate  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser(description="вимірювання зсуву часу для розмітки")
    ap.add_argument("--day", required=True, choices=sorted(CICIDS2017))
    ap.add_argument("--edges", required=True)
    ap.add_argument("--windows", required=True)
    ap.add_argument("--dt", type=float, default=30.0)
    ap.add_argument("--figures-dir", default="results/figures")
    args = ap.parse_args()

    edges = pd.read_parquet(args.edges)
    windows = pd.read_parquet(args.windows)
    intervals = CICIDS2017[args.day]
    best, scan = estimate_tz_offset(edges, windows, intervals, args.dt)

    print(scan.sort_values("ratio", ascending=False).head(5).to_string(index=False))
    print(f"\nнайкращий зсув: {best:+.1f} год")
    print("використовуйте його як --tz-offset у scripts/compute_features.py")

    # reindex за таблицею вікон: victim_packet_rate пропускає вікна без жертви,
    # і без цього на графіку вони з'єдналися б лінією замість нулів
    rate = victim_packet_rate(edges, intervals[0].victim).reindex(
        windows["window_id"], fill_value=0
    )
    fig, axes = plt.subplots(2, 1, figsize=(8, 6))
    axes[0].plot(rate.index, rate.to_numpy())
    axes[0].set_title(f"пакети до жертви {intervals[0].victim} ({args.day})")
    axes[0].set_xlabel("вікно")
    axes[1].plot(scan["tz_offset_hours"], scan["ratio"], marker="o", ms=3)
    axes[1].axvline(best, color="red", linestyle="--", label=f"{best:+.1f} год")
    axes[1].set_xlabel("зсув, годин")
    axes[1].set_ylabel("відношення інтенсивностей")
    axes[1].legend()
    fig.tight_layout()
    out = Path(args.figures_dir)
    out.mkdir(parents=True, exist_ok=True)
    fig.savefig(out / f"tz_check_{args.day}.pdf")
    print(f"рисунок: {out / f'tz_check_{args.day}.pdf'}")


if __name__ == "__main__":
    main()
