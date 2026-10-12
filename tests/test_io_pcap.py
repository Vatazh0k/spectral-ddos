"""Читання PCAP: беремо лише IPv4, решту пропускаємо."""
import inspect
import socket

import dpkt
import pytest

from specad import io_pcap
from specad.io_pcap import iter_packets
from specad.ipaddr import ip_to_int


def ip_packet(src: str, dst: str) -> bytes:
    ip = dpkt.ip.IP(
        src=socket.inet_aton(src),
        dst=socket.inet_aton(dst),
        p=dpkt.ip.IP_PROTO_TCP,
        data=dpkt.tcp.TCP(sport=40000, dport=80),
    )
    ip.len = len(bytes(ip))
    eth = dpkt.ethernet.Ethernet(
        src=b"\x00\x01\x02\x03\x04\x05",
        dst=b"\x06\x07\x08\x09\x0a\x0b",
        type=dpkt.ethernet.ETH_TYPE_IP,
        data=ip,
    )
    return bytes(eth)


def arp_packet() -> bytes:
    eth = dpkt.ethernet.Ethernet(
        src=b"\x00\x01\x02\x03\x04\x05",
        dst=b"\xff\xff\xff\xff\xff\xff",
        type=dpkt.ethernet.ETH_TYPE_ARP,
        data=dpkt.arp.ARP(),
    )
    return bytes(eth)


def write_pcap(path, packets):
    with open(path, "wb") as fh:
        writer = dpkt.pcap.Writer(fh)
        for ts, buf in packets:
            writer.writepkt(buf, ts=ts)


def test_reads_ipv4_and_skips_arp(tmp_path):
    p = tmp_path / "sample.pcap"
    write_pcap(
        p,
        [
            (1000.0, ip_packet("10.0.0.1", "10.0.0.2")),
            (1000.5, arp_packet()),
            (1001.0, ip_packet("10.0.0.2", "10.0.0.1")),
        ],
    )
    records = list(iter_packets(p))
    assert len(records) == 2
    ts, src, dst, length = records[0]
    assert ts == 1000.0
    assert src == ip_to_int("10.0.0.1") and dst == ip_to_int("10.0.0.2")
    assert length == len(ip_packet("10.0.0.1", "10.0.0.2"))
    assert records[1][1] == ip_to_int("10.0.0.2")


def test_is_a_generator_not_a_list(tmp_path):
    p = tmp_path / "sample.pcap"
    write_pcap(p, [(1.0, ip_packet("10.0.0.1", "10.0.0.2"))])
    gen = iter_packets(p)
    assert inspect.isgenerator(gen)
    assert next(gen)[1] == ip_to_int("10.0.0.1")


def test_corruption_far_from_the_end_is_not_hidden(tmp_path, monkeypatch):
    # рішення приймається за позицією у файлі: NeedData далеко від кінця — це
    # пошкодження, і проковтнути його означало б тихо втратити решту пакетів.
    # Читач підміняється, бо зібрати справді пошкоджений pcapng у тесті надто крихко.
    p = tmp_path / "big.pcap"
    write_pcap(p, [(1.0, ip_packet("10.0.0.1", "10.0.0.2"))])
    with open(p, "ab") as fh:
        fh.write(b"\x00" * (io_pcap.MAX_RECORD_BYTES + 1024))

    class FailingReader:
        def __iter__(self):
            return self

        def __next__(self):
            raise dpkt.NeedData("перерваний блок")

    monkeypatch.setattr(io_pcap, "_reader", lambda fh: FailingReader())
    with pytest.raises(dpkt.NeedData):
        list(iter_packets(p))


def test_truncated_tail_is_treated_as_end_of_file(tmp_path, capsys):
    # одна зіпсована кінцівка не повинна валити багатогодинний прохід по денному PCAP
    p = tmp_path / "truncated.pcap"
    write_pcap(p, [(1.0, ip_packet("10.0.0.1", "10.0.0.2"))])
    with open(p, "ab") as fh:
        fh.write(b"\x00\x01\x02\x03\x04\x05\x06")
    records = list(iter_packets(p))
    assert len(records) == 1
    assert "обривається" in capsys.readouterr().err


def test_non_ethernet_capture_is_rejected(tmp_path):
    # розбір кадрів не-Ethernet захоплення дав би тихо неповні дані
    p = tmp_path / "raw.pcap"
    with open(p, "wb") as fh:
        writer = dpkt.pcap.Writer(fh, linktype=dpkt.pcap.DLT_RAW)
        writer.writepkt(b"\x45\x00\x00\x14" + b"\x00" * 16, ts=1.0)
    with pytest.raises(ValueError, match="Ethernet"):
        list(iter_packets(p))
