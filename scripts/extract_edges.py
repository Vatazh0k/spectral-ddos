#!/usr/bin/env python3
"""Етап 1: PCAP → агрегати ребер по вікнах і підсумки вікон.

Приклад:
    .venv/bin/python scripts/extract_edges.py \
        --pcap data/raw/Monday-WorkingHours.pcap --day monday --dt 30
"""

from __future__ import annotations

import argparse
import itertools
import os
import sys
import time
from pathlib import Path

import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from specad.io_pcap import iter_packets  # noqa: E402
from specad.windowing import WINDOW_COLUMNS, WINDOW_DTYPES, iter_window_aggregates  # noqa: E402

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

ARROW_BY_DTYPE = {"int32": pa.int32(), "int64": pa.int64(), "float64": pa.float64()}

# схема походить від WINDOW_DTYPES, щоб не розходитися з контрактом двома списками
WINDOW_SCHEMA = pa.schema([(name, ARROW_BY_DTYPE[dtype]) for name, dtype in WINDOW_DTYPES.items()])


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
    if not args.dt > 0:  # not (>0), а не <=0: так відсікається й nan
        ap.error("--dt має бути додатним числом")
    if args.max_packets < 0:
        ap.error("--max-packets не може бути від'ємним")

    records = iter_packets(args.pcap)
    if args.max_packets:
        records = itertools.islice(records, args.max_packets)
    try:
        first = next(records)
    except StopIteration:
        raise SystemExit("у файлі немає IPv4-пакетів")
    except ValueError as exc:
        # не-Ethernet захоплення: повідомлення з io_pcap уже пояснює причину
        raise SystemExit(str(exc))
    ts0 = first[0]
    records = itertools.chain([first], records)

    # каталоги створюємо лише після того, як файл справді читається: інакше
    # хибний шлях до PCAP лишав би по собі порожні edges/ і windows/
    out_dir = Path(args.out_dir)
    (out_dir / "edges").mkdir(parents=True, exist_ok=True)
    (out_dir / "windows").mkdir(parents=True, exist_ok=True)
    # :g, а не int(): інакше --dt 0.5 і --dt 0.9 дали б однакову назву файлу
    # вибірка не має затирати денні агрегати: далі всі числа були б хибні, і в артефактах
    # про це не було б жодного слова
    sample = f"_sample{args.max_packets}" if args.max_packets else ""
    tag = f"{args.day}_w{args.dt:g}{sample}"
    edges_path = out_dir / "edges" / f"{tag}.parquet"
    windows_path = out_dir / "windows" / f"{tag}.parquet"

    # пишемо у тимчасові файли й перейменовуємо в кінці: інакше збій на середині
    # лишав би половинчасту таблицю ребер під кінцевим іменем, і вона б тихо
    # поєдналася зі старою таблицею вікон від попереднього прогону
    edges_tmp = edges_path.with_name(edges_path.name + ".tmp")
    windows_tmp = windows_path.with_name(windows_path.name + ".tmp")

    summaries: list[dict] = []
    started = time.monotonic()
    try:
        with pq.ParquetWriter(edges_tmp, EDGE_SCHEMA, compression="zstd") as writer:
            for edges_df, summary in iter_window_aggregates(records, ts0, args.dt):
                if len(edges_df):
                    writer.write_table(
                        pa.Table.from_pandas(edges_df, schema=EDGE_SCHEMA, preserve_index=False)
                    )
                summaries.append(summary)
                if len(summaries) % 200 == 0:
                    done = len(summaries)
                    print(
                        f"{done} вікон, {time.monotonic() - started:.0f} с",
                        file=sys.stderr,
                        flush=True,
                    )

        windows = pd.DataFrame(summaries, columns=list(WINDOW_COLUMNS)).astype(WINDOW_DTYPES)
        pq.write_table(
            pa.Table.from_pandas(windows, schema=WINDOW_SCHEMA, preserve_index=False),
            windows_tmp,
            compression="zstd",
        )
    except BaseException:
        # по собі не лишаємо половинчастих .tmp, а кінцеві файли попереднього прогону цілі
        for leftover in (edges_tmp, windows_tmp):
            leftover.unlink(missing_ok=True)
        raise

    os.replace(edges_tmp, edges_path)
    os.replace(windows_tmp, windows_path)
    total_late = int(windows["late_packets"].sum())
    total_packets = int(windows["packets"].sum())
    if total_packets and total_late > 0.01 * total_packets:
        print(
            f"попередження: {total_late} з {total_packets} пакетів прийшли не в порядку часу "
            "(понад 1 %): найімовірніше, у файлі є зсув часу",
            file=sys.stderr,
        )
    print(
        f"готово: {len(windows)} вікон, {total_packets} пакетів, "
        f"запізнілих {total_late}; {edges_path}, {windows_path}"
    )


if __name__ == "__main__":
    main()
