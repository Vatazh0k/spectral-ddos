"""Потокове читання PCAP/PCAPNG: віддаємо лише IPv4-пакети."""

from __future__ import annotations

from pathlib import Path
from typing import BinaryIO, Iterator

import dpkt

PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"


def _reader(fh: BinaryIO):
    """PCAP чи PCAPNG — визначаємо за магічними байтами."""
    magic = fh.read(4)
    fh.seek(0)
    if magic == PCAPNG_MAGIC:
        return dpkt.pcapng.Reader(fh)
    return dpkt.pcap.Reader(fh)


def iter_packets(path: str | Path) -> Iterator[tuple[float, int, int, int]]:
    """Віддає (ts, src_ip, dst_ip, length) для кожного IPv4-пакета файлу.

    length — повний розмір кадру на дроті. Не-IPv4 (ARP, IPv6) і пакети, які не
    розбираються, пропускаються.
    """
    with open(path, "rb") as fh:
        for ts, buf in _reader(fh):
            try:
                eth = dpkt.ethernet.Ethernet(buf)
            except (dpkt.UnpackError, IndexError):
                continue
            ip = eth.data
            if not isinstance(ip, dpkt.ip.IP):
                continue
            yield (
                float(ts),
                int.from_bytes(ip.src, "big"),
                int.from_bytes(ip.dst, "big"),
                len(buf),
            )
