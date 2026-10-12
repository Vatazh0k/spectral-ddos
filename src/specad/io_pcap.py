"""Потокове читання PCAP/PCAPNG: віддаємо лише IPv4-пакети."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import BinaryIO, Iterator

import dpkt

PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"

MAX_RECORD_BYTES = 262_144
"""Скільки байтів наприкінці файлу ще може займати обрізаний запис.

Якщо після відмови читача лишається більше, це пошкодження всередині файлу, а не його
кінець: проковтнути решту означало б тихо втратити дані (у pcapng саме так гублилося
дві третини пакетів).
"""


def _reader(fh: BinaryIO):
    """PCAP чи PCAPNG — визначаємо за магічними байтами; канал має бути Ethernet."""
    magic = fh.read(4)
    fh.seek(0)
    reader = dpkt.pcapng.Reader(fh) if magic == PCAPNG_MAGIC else dpkt.pcap.Reader(fh)
    link_type = reader.datalink()
    if link_type != dpkt.pcap.DLT_EN10MB:
        raise ValueError(
            f"захоплення записане не з Ethernet (datalink={link_type}): розбір кадрів дав би "
            "тихо неповні дані, тож читання припинено"
        )
    return reader


def iter_packets(path: str | Path) -> Iterator[tuple[float, int, int, int]]:
    """Віддає (ts, src_ip, dst_ip, length) для кожного IPv4-пакета файлу.

    length — довжина збереженого кадру; якщо захоплення робилося з обрізанням
    (snaplen), вона менша за розмір кадру на дроті. Не-IPv4 (ARP, IPv6) і кадри,
    які не розбираються, пропускаються. Обрізаний останній запис файлу трактується
    як кінець файлу з попередженням: інакше одна зіпсована кінцівка валила б
    багатогодинний прохід по денному PCAP.
    """
    with open(path, "rb") as fh:
        size = os.fstat(fh.fileno()).st_size
        records = iter(_reader(fh))
        while True:
            try:
                ts, buf = next(records)
            except StopIteration:
                break
            except dpkt.NeedData:
                if size - fh.tell() > MAX_RECORD_BYTES:
                    raise  # пошкодження всередині файлу, а не обрізана кінцівка
                print(
                    f"попередження: {path} обривається на неповному записі, читання спинено",
                    file=sys.stderr,
                )
                break
            try:
                eth = dpkt.ethernet.Ethernet(buf)
            except (dpkt.UnpackError, IndexError):
                continue
            ip = eth.data
            if not isinstance(ip, dpkt.ip.IP) or ip.v != 4:
                continue
            yield (
                float(ts),
                int.from_bytes(ip.src, "big"),
                int.from_bytes(ip.dst, "big"),
                len(buf),
            )
