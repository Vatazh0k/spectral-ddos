"""CLI етапу 1 має покласти на диск два parquet із правильними схемами."""
import subprocess
import sys
from pathlib import Path

import dpkt
import pandas as pd
import pyarrow.parquet as pq

from specad.ipaddr import ip_to_int
from tests.test_io_pcap import ip_packet, write_pcap

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "extract_edges.py"


def run_cli(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True)


def test_cli_writes_edges_and_windows(tmp_path):
    pcap = tmp_path / "monday.pcap"
    write_pcap(
        pcap,
        [
            (1000.0, ip_packet("10.0.0.1", "10.0.0.2")),
            (1001.0, ip_packet("10.0.0.1", "10.0.0.3")),
            (1042.0, ip_packet("10.0.0.1", "10.0.0.2")),
        ],
    )
    out = tmp_path / "data"
    proc = run_cli("--pcap", str(pcap), "--day", "monday", "--dt", "30", "--out-dir", str(out))
    assert proc.returncode == 0, proc.stderr

    edges_path = out / "edges" / "monday_w30.parquet"
    windows_path = out / "windows" / "monday_w30.parquet"
    edges = pd.read_parquet(edges_path)
    windows = pd.read_parquet(windows_path)

    assert edges["window_id"].tolist() == [0, 0, 1]
    assert str(edges["ip_a"].dtype) == "uint32" and str(edges["bytes"].dtype) == "int64"
    assert windows["window_id"].tolist() == [0, 1]
    assert windows["packets"].tolist() == [2, 1]
    assert windows["n_nodes"].tolist() == [3, 2]
    assert set(edges["ip_a"]) == {ip_to_int("10.0.0.1")}
    # схеми на диску мусять дослівно відповідати контракту даних
    from importlib.util import module_from_spec, spec_from_file_location

    spec = spec_from_file_location("extract_edges", SCRIPT)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    assert pq.read_schema(edges_path).equals(module.EDGE_SCHEMA)
    assert pq.read_schema(windows_path).equals(module.WINDOW_SCHEMA)
    assert module.WINDOW_SCHEMA.names == list(module.WINDOW_COLUMNS)
    assert not list(out.glob("**/*.tmp"))


def test_fractional_window_length_gets_its_own_file_name(tmp_path):
    pcap = tmp_path / "monday.pcap"
    write_pcap(pcap, [(1000.0, ip_packet("10.0.0.1", "10.0.0.2"))])
    out = tmp_path / "data"
    assert run_cli("--pcap", str(pcap), "--day", "d", "--dt", "0.5", "--out-dir", str(out)).returncode == 0
    assert run_cli("--pcap", str(pcap), "--day", "d", "--dt", "0.9", "--out-dir", str(out)).returncode == 0
    names = sorted(path.name for path in (out / "edges").iterdir())
    assert names == ["d_w0.5.parquet", "d_w0.9.parquet"]


def test_unreadable_pcap_leaves_no_output_directories(tmp_path):
    out = tmp_path / "data"
    proc = run_cli("--pcap", str(tmp_path / "missing.pcap"), "--day", "d", "--out-dir", str(out))
    assert proc.returncode != 0
    assert not out.exists()


def test_invalid_arguments_are_rejected_by_argparse(tmp_path):
    pcap = tmp_path / "monday.pcap"
    write_pcap(pcap, [(1000.0, ip_packet("10.0.0.1", "10.0.0.2"))])
    out = tmp_path / "data"
    for bad in (("--dt", "0"), ("--dt", "nan"), ("--max-packets", "-1")):
        proc = run_cli("--pcap", str(pcap), "--day", "d", *bad, "--out-dir", str(out))
        # код 2 і назва опції у stderr означають, що це саме наша перевірка,
        # а не випадковий виняток десь глибше
        assert proc.returncode == 2, bad
        assert bad[0] in proc.stderr, bad
    assert not out.exists()


def test_cli_warns_when_many_packets_are_out_of_time_order(tmp_path):
    # частка запізнілих пакетів — єдиний симптом зсуву часу, замалого для межі розриву
    pcap = tmp_path / "skewed.pcap"
    write_pcap(
        pcap,
        [
            (1015.0, ip_packet("10.0.0.1", "10.0.0.2")),
            (1002.0, ip_packet("10.0.0.1", "10.0.0.3")),
        ],
    )
    out = tmp_path / "data"
    proc = run_cli("--pcap", str(pcap), "--day", "d", "--dt", "10", "--out-dir", str(out))
    assert proc.returncode == 0, proc.stderr
    assert "не в порядку часу" in proc.stderr


def test_failed_run_leaves_neither_partial_nor_temporary_files(tmp_path):
    # розрив у часі понад межу: прогін має впасти, не лишивши по собі нічого
    pcap = tmp_path / "broken.pcap"
    write_pcap(
        pcap,
        [
            (1000.0, ip_packet("10.0.0.1", "10.0.0.2")),
            (1000.0 + 30.0 * 20_000, ip_packet("10.0.0.1", "10.0.0.3")),
        ],
    )
    out = tmp_path / "data"
    proc = run_cli("--pcap", str(pcap), "--day", "d", "--dt", "30", "--out-dir", str(out))
    assert proc.returncode != 0
    assert not list(out.glob("**/*.parquet"))
    assert not list(out.glob("**/*.tmp"))


def test_sample_run_does_not_overwrite_a_full_day(tmp_path):
    pcap = tmp_path / "monday.pcap"
    write_pcap(
        pcap,
        [
            (1000.0, ip_packet("10.0.0.1", "10.0.0.2")),
            (1001.0, ip_packet("10.0.0.1", "10.0.0.3")),
        ],
    )
    out = tmp_path / "data"
    assert run_cli("--pcap", str(pcap), "--day", "monday", "--dt", "30", "--out-dir", str(out)).returncode == 0
    assert run_cli(
        "--pcap", str(pcap), "--day", "monday", "--dt", "30", "--out-dir", str(out), "--max-packets", "1"
    ).returncode == 0
    names = sorted(path.name for path in (out / "edges").iterdir())
    assert names == ["monday_w30.parquet", "monday_w30_sample1.parquet"]


def test_non_ethernet_capture_fails_with_a_clear_message(tmp_path):
    pcap = tmp_path / "raw.pcap"
    with open(pcap, "wb") as fh:
        writer = dpkt.pcap.Writer(fh, linktype=dpkt.pcap.DLT_RAW)
        writer.writepkt(b"\x45\x00\x00\x14" + b"\x00" * 16, ts=1.0)
    out = tmp_path / "data"
    proc = run_cli("--pcap", str(pcap), "--day", "d", "--out-dir", str(out))
    assert proc.returncode != 0
    assert "Ethernet" in proc.stderr
    assert "Traceback" not in proc.stderr
