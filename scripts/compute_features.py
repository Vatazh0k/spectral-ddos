#!/usr/bin/env python3
"""Етап 2: агрегати ребер (+ інжекція, + розмітка) → таблиця ознак вікон.

Приклади:
    # чистий нормальний день
    .venv/bin/python scripts/compute_features.py \
        --edges data/edges/monday_w30.parquet --windows data/windows/monday_w30.parquet \
        --out results/features/monday_clean.parquet

    # день з реальними атаками
    .venv/bin/python scripts/compute_features.py \
        --edges data/edges/friday_w30.parquet --windows data/windows/friday_w30.parquet \
        --out results/features/friday_real.parquet --day friday --tz-offset -3 --dt 30

    # нормальний день із синтетичним DDoS
    .venv/bin/python scripts/compute_features.py \
        --edges data/edges/monday_w30.parquet --windows data/windows/monday_w30.parquet \
        --out results/features/monday_S1_500.parquet \
        --inject S1 --n-bots 500 --victim 192.168.10.50 --positions 20
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from specad.injection import choose_start_windows, config_for  # noqa: E402
from specad.injection import packets_per_bot as realized_packets  # noqa: E402
from specad.ipaddr import ip_to_int  # noqa: E402
from specad.labels import CICIDS2017, EXCLUDED_CICIDS2017, label_windows  # noqa: E402
from specad.pipeline import compute_feature_table, inject_many, median_window_packets  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser(description="агрегати ребер → ознаки вікон")
    ap.add_argument("--edges", required=True)
    ap.add_argument("--windows", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--weight", default="log", choices=["bin", "log", "raw"])
    ap.add_argument("--day", default="", help="monday / wednesday / friday; для реальної розмітки")
    ap.add_argument(
        "--tz-offset",
        type=float,
        default=None,
        help="зсув локального часу датасету; вимірюється scripts/check_timezone.py",
    )
    ap.add_argument("--dt", type=float, default=30.0)
    ap.add_argument("--inject", default="", choices=["", "S1", "S2", "S3", "S4"])
    ap.add_argument("--n-bots", type=int, default=0)
    ap.add_argument("--volume-ratio", type=float, default=0.0, help="0 — типове значення сценарію")
    ap.add_argument("--duration", type=int, default=1)
    ap.add_argument("--positions", type=int, default=20, help="скільки вікон атакувати")
    ap.add_argument("--victim", default="192.168.10.50")
    ap.add_argument("--seed", type=int, default=0)
    args = ap.parse_args()
    if args.day in CICIDS2017 and not args.inject and args.tz_offset is None:
        ap.error(
            "--tz-offset обов'язковий разом із --day: зсув вимірюють "
            "(scripts/check_timezone.py), а не вгадують"
        )

    edges = pd.read_parquet(args.edges)
    windows = pd.read_parquet(args.windows)
    # крок вікон у даних мусить відповідати --dt: інакше в таблицю пішов би неправильний
    # розмір вікна, а розмітка реальних атак зсунулася б на межах інтервалів
    if len(windows) > 1:
        step = float(np.median(np.diff(windows["win_start_ts"].to_numpy())))
        if abs(step - args.dt) > 1e-6:
            ap.error(f"--dt {args.dt} не відповідає крокові вікон у даних ({step})")
    labels = None
    excluded = None
    # усе, що визначає числа в таблиці, лягає в таблицю: артефакт має казати, як його отримано
    meta = {
        "scenario": "",
        "n_bots": 0,
        "volume_ratio": 0.0,
        "duration": 0,
        "positions": 0,
        "seed": args.seed,
        "bytes_per_packet": 0,
        "packets_per_bot": 0,
        "dt": args.dt,
        "tz_offset": float("nan"),
    }

    if args.inject:
        overrides = {"duration": args.duration, "seed": args.seed}
        if args.volume_ratio:
            overrides["volume_ratio"] = args.volume_ratio
        cfg = config_for(args.inject, n_bots=args.n_bots, victim=ip_to_int(args.victim), **overrides)
        positions = choose_start_windows(windows, args.positions, cfg.duration, args.seed)
        # медіана береться з вікон ДО інжекції й передається в inject_many явно: записане число
        # пакетів на бота мусить бути тим самим, що дало ребра, а не порахованим із вікон,
        # у які атаку вже додано
        median_packets = median_window_packets(windows)
        edges, windows, labels = inject_many(edges, windows, cfg, positions, median_packets)
        meta.update(
            {
                "scenario": cfg.scenario,
                "n_bots": cfg.n_bots,
                "volume_ratio": cfg.volume_ratio,
                "duration": cfg.duration,
                "positions": len(positions),
                "bytes_per_packet": cfg.bytes_per_packet,
                # фактична, а не замовлена інтенсивність: при великому N межа «щонайменше
                # один пакет на бота» робить різні volume_ratio однаковими за фактом
                "packets_per_bot": realized_packets(cfg, median_packets),
            }
        )
    elif args.day in CICIDS2017:
        labels = label_windows(windows, CICIDS2017[args.day], args.dt, args.tz_offset)
        excluded = label_windows(
            windows, EXCLUDED_CICIDS2017[args.day], args.dt, args.tz_offset
        )
        meta.update({"scenario": f"real:{args.day}", "tz_offset": args.tz_offset})

    table = compute_feature_table(edges, windows, weight=args.weight, labels=labels, meta=meta)
    table["excluded"] = excluded if excluded is not None else np.int8(0)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    table.to_parquet(out, index=False)
    print(f"готово: {len(table)} вікон, атакованих {int(table['label'].sum())} → {out}")


if __name__ == "__main__":
    main()
