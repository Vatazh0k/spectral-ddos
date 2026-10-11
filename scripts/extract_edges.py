#!/usr/bin/env python3
"""Етап 1: PCAP → агрегати ребер по вікнах і підсумки вікон.

Приклад:
    .venv/bin/python scripts/extract_edges.py \
        --pcap data/raw/Monday-WorkingHours.pcap --day monday --dt 30
"""

from __future__ import annotations

import argparse
import itertools
import sys
import time
from pathlib import Path

import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from specad.io_pcap import iter_packets  # noqa: E402
from specad.windowing import WINDOW_COLUMNS, iter_window_aggregates  # noqa: E402

EDGE_SCHEMA = pa.schema(
    [
        ("window_id", pa.int32()),
        ("win_start_ts", pa.float64()),
        ("ip_a", pa.uint32()),
        ("ip_b", pa.uint32()),
        ("packets", pa.int32()),
        ("bytes", pa.int64()),
    ]
)

WINDOW_SCHEMA = pa.schema(
    [
        ("window_id", pa.int32()),
        ("win_start_ts", pa.float64()),
        ("packets", pa.int64()),
        ("bytes", pa.int64()),
        ("n_nodes", pa.int32()),
        ("n_edges", pa.int32()),
        ("entropy_src", pa.float64()),
        ("entropy_dst", pa.float64()),
        ("late_packets", pa.int32()),
        ("self_loop_packets", pa.int32()),
    ]
)


def main() -> None:
    ap = argparse.ArgumentParser(description="PCAP → агрегати ребер по вікнах")
    ap.add_argument("--pcap", required=True, help="шлях до PCAP/PCAPNG")
    ap.add_argument("--day", required=True, help="мітка дня, напр. monday")
    ap.add_argument("--dt", type=float, default=30.0, help="довжина вікна в секундах")
    ap.add_argument("--out-dir", default="data", help="куди писати edges/ і windows/")
    ap.add_argument(
        "--max-packets",
        type=int,
        default=0,
        help="обробити лише перші N пакетів (0 — усі); для швидких перевірок",
    )
    args = ap.parse_args()

    records = iter_packets(args.pcap)
    if args.max_packets:
        records = itertools.islice(records, args.max_packets)
    try:
        first = next(records)
    except StopIteration:
        raise SystemExit("у файлі немає IPv4-пакетів")
    ts0 = first[0]
    records = itertools.chain([first], records)

    # каталоги створюємо лише після того, як файл справді читається: інакше
    # хибний шлях до PCAP лишав би по собі порожні edges/ і windows/
    out_dir = Path(args.out_dir)
    (out_dir / "edges").mkdir(parents=True, exist_ok=True)
    (out_dir / "windows").mkdir(parents=True, exist_ok=True)
    # :g, а не int(): інакше --dt 0.5 і --dt 0.9 дали б однакову назву файлу
    tag = f"{args.day}_w{args.dt:g}"
    edges_path = out_dir / "edges" / f"{tag}.parquet"
    windows_path = out_dir / "windows" / f"{tag}.parquet"

    summaries: list[dict] = []
    started = time.monotonic()
    with pq.ParquetWriter(edges_path, EDGE_SCHEMA, compression="zstd") as writer:
        for edges_df, summary in iter_window_aggregates(records, ts0, args.dt):
            if len(edges_df):
                writer.write_table(pa.Table.from_pandas(edges_df, schema=EDGE_SCHEMA, preserve_index=False))
            summaries.append(summary)
            if len(summaries) % 200 == 0:
                done = len(summaries)
                print(
                    f"{done} вікон, {time.monotonic() - started:.0f} с",
                    file=sys.stderr,
                    flush=True,
                )

    windows = pd.DataFrame(summaries, columns=list(WINDOW_COLUMNS))
    pq.write_table(
        pa.Table.from_pandas(windows, schema=WINDOW_SCHEMA, preserve_index=False),
        windows_path,
        compression="zstd",
    )
    total_late = int(windows["late_packets"].sum())
    print(
        f"готово: {len(windows)} вікон, {int(windows['packets'].sum())} пакетів, "
        f"запізнілих {total_late}; {edges_path}, {windows_path}"
    )


if __name__ == "__main__":
    main()
