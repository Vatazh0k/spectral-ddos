"""CLI етапу 1 має покласти на диск два parquet із правильними схемами."""
import subprocess
import sys
from pathlib import Path

import pandas as pd

from specad.ipaddr import ip_to_int
from tests.test_io_pcap import ip_packet, write_pcap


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
    cmd = [
        sys.executable,
        str(Path("scripts/extract_edges.py")),
        "--pcap", str(pcap),
        "--day", "monday",
        "--dt", "30",
        "--out-dir", str(out),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr

    edges = pd.read_parquet(out / "edges" / "monday_w30.parquet")
    windows = pd.read_parquet(out / "windows" / "monday_w30.parquet")

    assert edges["window_id"].tolist() == [0, 0, 1]
    assert str(edges["ip_a"].dtype) == "uint32" and str(edges["bytes"].dtype) == "int64"
    assert windows["window_id"].tolist() == [0, 1]
    assert windows["packets"].tolist() == [2, 1]
    assert windows["n_nodes"].tolist() == [3, 2]
    assert set(edges["ip_a"]) == {ip_to_int("10.0.0.1")}
