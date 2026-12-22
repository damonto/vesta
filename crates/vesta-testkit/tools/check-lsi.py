#!/usr/bin/env python3
"""Exercise the LSE base and two in-memory profile endpoints over Linux USB/IP and PC/SC."""
import argparse
from pathlib import Path
import runpy

tools = Path(__file__).resolve().parent
linux = runpy.run_path(str(tools / "check-linux.py"))
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--lab", required=True, type=Path)
parser.add_argument("--reader", required=True, type=Path)
parser.add_argument("--port", default=3268, type=int)
args = parser.parse_args()
upp = args.lab / "smdpp-data/upp"
configure = "807C04000980010190010391010200"
atr = "80113B979780A1453FC6828031E073F62157BD"
trace = [
    ("807C0001", "6985"),
    (configure, "800101900203039101029000"),
    (configure, "6985"),
    ("0070000001", "019000"),
    ("01A4000C022FE2", "9000"),
    ("807C0001", "9000"),
    ("01B000000A", "6881"),
    ("01A4040C07F0564553540101", "9000"),
    ("8140000002", "00009000"),
    ("807C0002", "6A86"),
    ("8140000002", "00009000"),
    ("807C0000", "9000"),
    ("01B000000A", "980010325476981032149000"),
    ("807C010100", atr + "9000"),
    ("8140000002", "6881"),
    ("807C0000", "9000"),
    ("01B000000A", "980010325476981032149000"),
]
with linux["mounted_exporter"](args.port, [args.reader, f'127.0.0.1:{args.port}',
                                         upp / "VESTA.der", upp / "VESTA-ACTIVITY-EVENTS.der"]):
    for protocol in ("T=0", "T=1"):
        linux["checks"]["check_sequence"](trace, protocol)
        print(f"{protocol}: configured two LSIs, interleaved APDUs and reset one LSE")
