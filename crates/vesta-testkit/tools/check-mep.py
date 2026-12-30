#!/usr/bin/env python3
"""Exercise Linux MEP-B, MEP-A1 and MEP-A2 port assignment and cold recovery."""
import argparse
from pathlib import Path
import runpy
import sqlite3
import subprocess
import sys
import tempfile

from lab_card import init_command

linux = runpy.run_path(str(Path(__file__).with_name("check-linux.py")))
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--lab", type=Path, required=True)
parser.add_argument("--vesta", type=Path, required=True)
parser.add_argument("--port", type=int, default=3268)
args = parser.parse_args()
first_id = "98001032547698103214"
second_id = "98001032547698103224"
configure = ("807C04000980010190010391010200", "800101900203039101029000")
isdr = ("01A4040C10A0000005591010FFFFFFFF8900000100", "9000")
open_channel = ("0070000001", "019000")
select_file = ("01A4000C022FE2", "9000")
usim = ("00A4040C0CA0000000871002FF49FF0589", "9000")
atr = "80113B979780A1453FC6828031E073F62157BD9000"


def switch(port, iccid):
    return [(f"807C00{port:02x}", "9000"), open_channel, isdr,
            ("8010000003000080", "9000"),
            ("81E2910014BF3111A00C5A0A" + iccid + "8101FF00", "BF3103800100910B"),
            ("801200000B", "D0098103010104820281829000"),
            (f"807C01{port:02x}00", atr)]


with tempfile.TemporaryDirectory() as temp:
    root = Path(temp)
    db = root / "card.db"
    first = args.lab / "smdpp-data/upp/VESTA.der"
    second = root / "second.der"
    contents = first.read_bytes()
    for old, new in [(first_id, second_id), ("89000123456789012341", "89000123456789012342")]:
        marker = bytes.fromhex(old)
        if contents.count(marker) != 1:
            raise ValueError("expected one ICCID in the fixture for each encoding")
        contents = contents.replace(marker, bytes.fromhex(new))
    # The two enabled Profiles contribute different timeouts to the factory EF.UMPC.
    power = bytes.fromhex("83053c3c000000")
    if contents.count(power) != 1:
        raise ValueError("expected one TS.48 EF.UMPC fillFileContent")
    second.write_bytes(contents.replace(power, bytes.fromhex("83053c14000000")))
    subprocess.run(init_command(args.vesta, db, linux["EID"], "--mep-b-ports", "2", "--factory-umpc", "1e1e010000",
                    "--factory-test-profile", first, "--factory-test-profile", second), check=True)
    serve = [args.vesta, "serve", db, "--listen-address", f"127.0.0.1:{args.port}"]
    # A fresh challenge binds a session to its port. Only the challenge value is random.
    challenge = "81E2910003BF2E0000"
    cancel = "81E2910009BF410680010181011000"
    release = ("01708001", "9000")
    trace = [
        configure, open_channel, isdr, (challenge, None), release,
        ("807C010100", atr), open_channel, isdr,
        ("81E2910003BF7D0000", "6A88"), (cancel, "6985"), (cancel, "BF41038101059000"),
        (challenge, None), release, ("807C0000", "9000"), open_channel, isdr,
        (challenge, None), release, ("807C0001", "9000"), open_channel, isdr,
        (cancel, "6985"),
    ]
    with linux["mounted_exporter"](args.port, serve):
        replies = linux["checks"]["exchange_sequence"]([apdu for apdu, _ in trace])
        for (apdu, expected), reply in zip(trace, replies):
            if expected is None:
                if len(reply) != 23 or reply[:5].hex() != "bf2e128010" or reply[-2:] != bytes.fromhex("9000"):
                    raise AssertionError("invalid eUICC challenge response")
            elif reply != bytes.fromhex(expected):
                raise AssertionError(f"{apdu}: expected {expected}, got {reply.hex()}")
    with linux["mounted_exporter"](args.port, serve):
        # Acknowledge the second REFRESH and terminate the process before FETCH.
        linux["checks"]["check_sequence"]([configure] + switch(0, first_id) + switch(1, second_id)[:-2])
    with sqlite3.connect(db) as saved:
        pending = saved.execute("SELECT hex(pending_iccid), pending_enable FROM card_ports WHERE port=1").fetchone()
        if pending != (second_id, 1):
            raise AssertionError(f"missing committed port 1 REFRESH: {pending}")
    for protocol in ("T=0", "T=1"):
        # With no Le, the T=0 reader sends P3=00 and must return the first
        # status word. The caller can then request the three response bytes.
        if protocol == "T=0":
            lsi_status = [("807C0300", "6C03"), ("807C030003", "8001FF9000")]
        else:
            lsi_status = [("807C0300", "6700"), ("807C030000", "8001FF9000")]
        with linux["mounted_exporter"](args.port, serve):
            linux["checks"]["check_sequence"]([
                configure, *lsi_status, open_channel, select_file, ("01B000000A", first_id + "9000"),
                ("807C0001", "9000"), open_channel, select_file, ("01B000000A", second_id + "9000"),
                ("00A4000C023F00", "9000"), ("00B0880005", "1E1E0100009000"),
                usim, ("002000810839393938FFFFFFFF", "63C2"),
                ("807C0000", "9000"), ("00A4000C023F00", "9000"), ("00B0880005", "1E3C0100009000"),
                usim, ("00200081", "63C3"),
                ("0020008100", "63C3" if protocol == "T=0" else "6700"),
                ("002C008100", "63CA" if protocol == "T=0" else "6700"),
                ("807C010100", atr), ("01B000000A", "6881"),
                ("807C0000", "9000"), ("01B000000A", first_id + "9000"),
                isdr, ("81E2910007BF2D045C029F2400", "BF2D0EA00CE3049F240100E3049F2401019000"),
                ("807C0001", "9000"), open_channel, (isdr[0], "6985"),
                usim, ("002000810839393939FFFFFFFF", "9000"),
            ], protocol)
        print(f"{protocol}: SQLite reopen, Profile list, ICCIDs, PIN counters, ISD-R selection and logical reset passed")
    # Check the capacity negotiated by a terminal that can use only one active Profile.
    with linux["mounted_exporter"](args.port, serve):
        disable_peer = "81E2910014BF3211A00C5A0A" + second_id + "8101FF00"
        linux["checks"]["check_sequence"]([
            configure, open_channel, isdr, (disable_peer, "BF32038001009000"),
        ])
    with linux["mounted_exporter"](args.port, serve):
        limited = ("807C04000980010190010391010100", "800101900203039101019000")
        linux["checks"]["check_sequence"]([
            limited, ("807C0001", "9000"), open_channel, isdr, ("8010000003000080", "9000"),
            ("81E2910014BF3111A00C5A0A" + second_id + "8101FF00", "BF310380010A9000"),
        ])
    with linux["mounted_exporter"](args.port, serve):
        linux["checks"]["check_sequence"]([configure] + switch(1, second_id))
    with linux["mounted_exporter"](args.port, serve):
        disable_peer = "81E2910014BF3211A00C5A0A" + second_id + "8101FF00"
        linux["checks"]["check_sequence"]([
            configure, open_channel, isdr, ("807C0001", "9000"),
            ("8010000003000080", "9000"), ("807C0000", "9000"),
            (disable_peer, "BF32038001079000"),
            ("807C010100", atr), ("807C0000", "9000"),
            # Port 0 keeps its outstanding SET UP EVENT LIST while disabling port 1.
            ("801000001F" + "00" * 4 + "01" + "00" * 25 + "80", "910E"),
            ("801200000E", "D00C8103010500820281829901199000"),
            (disable_peer, "BF32038001009000"),
            ("801400000C810301050082028281830100", "9000"),
            ("81E2910007BF2D045C029F2400", "BF2D0AA008E3049F240100E3009000"),
            ("81E2910007BF34048202041000", "BF3403800100910B"),
            ("801200000B", "D0098103017901820281829000"),
        ])
    with linux["mounted_exporter"](args.port, serve):
        linux["checks"]["check_sequence"]([
            configure, open_channel, isdr, ("81E2910003BF2D0000", "BF2D02A0009000"),
        ])
    print("Cross-port disable, platform reset and empty Profile directory after reboot passed")

    # MEP-A2 reserves port 0 for the ISD-R and returns the assigned Profile
    # port in EnableProfileResponse. Reopen between the two transport passes.
    a2_db = root / "a2.db"
    subprocess.run(init_command(args.vesta, a2_db, linux["EID"], "--mep-a2-ports", "3",
                    "--factory-test-profile", first, "--factory-test-profile", second), check=True)
    serve = [args.vesta, "serve", a2_db, "--listen-address", f"127.0.0.1:{args.port}"]
    a2_config = ("807C04000980010290010291010200", "800102900202029101029000")

    def a2_change(iccid, enable, result, refresh=False):
        tag = "31" if enable else "32"
        flag = "FF" if refresh else "00"
        return ("81E2910014BF" + tag + "11A00C5A0A" + iccid + "8101" + flag + "00",
                "BF" + tag + f"{len(result) // 2:02X}" + result + "9000")

    for protocol in ("T=0", "T=1"):
        with linux["mounted_exporter"](args.port, serve):
            commands = [a2_config, open_channel, isdr]
            if protocol == "T=0":
                commands.extend([
                    a2_change(first_id, True, "800107", refresh=True),
                    a2_change(first_id, True, "800100810101"),
                    a2_change(second_id, True, "800100810102"),
                ])
            commands.extend([
                a2_change(first_id, True, "800102"),
                ("807C0001", "9000"), open_channel, (isdr[0], "6A82"),
                select_file, ("01B000000A", first_id + "9000"),
                ("807C0002", "9000"), open_channel,
                select_file, ("01B000000A", second_id + "9000"),
                ("807C0000", "9000"),
                a2_change(first_id, False, "800100"),
                a2_change(first_id, True, "800100810101"),
            ])
            linux["checks"]["check_sequence"](commands, protocol)
        with sqlite3.connect(a2_db) as saved:
            ports = saved.execute("SELECT esim_port, hex(iccid) FROM profiles ORDER BY esim_port").fetchall()
            if ports != [(1, first_id), (2, second_id)]:
                raise AssertionError(f"incorrect MEP-A2 assignments: {ports}")
        print(f"{protocol}: MEP-A2 dedicated ISD-R, automatic assignment and port reuse passed")

    metadata_db = root / "a2-metadata.db"
    owner = first.with_name("VESTA-DOMAIN-OWNER.der")
    subprocess.run(init_command(args.vesta, metadata_db, linux["EID"], "--mep-a2-ports", "2",
                    "--factory-test-profile", owner, "--factory-test-profile", second), check=True)
    with linux["mounted_exporter"](args.port, [args.vesta, "serve", metadata_db, "--listen-address", f"127.0.0.1:{args.port}"]):
        subprocess.run([sys.executable, linux["PCSC"], sys.executable,
                        linux["TOOLS"] / "check-security-domain.py", "--a2-metadata"], check=True)
    print("MEP-A2 Profile metadata update, dedicated-port REFRESH and ICCID passed")

    # The LPA supplies the target in A1, even if another port is empty.
    a1_db = root / "a1.db"
    subprocess.run(init_command(args.vesta, a1_db, linux["EID"], "--mep-a1-ports", "3",
                    "--factory-test-profile", first, "--factory-test-profile", second), check=True)
    serve = [args.vesta, "serve", a1_db, "--listen-address", f"127.0.0.1:{args.port}"]
    a1_config = ("807C04000980010290010191010200", "800102900201019101029000")
    management = ("807C0000", "9000")
    target = ("807C0002", "9000")
    lsi_profile = ("8010000023" + "00" * 34 + "10", "9000")
    target_profile = ("8010000003000080", "9000")
    def enable_a1(iccid, port, refresh, result):
        return ("81E2910017BF3114A00C5A0A" + iccid + "8101" + ("FF" if refresh else "00")
                + f"8201{port:02X}00", "BF31038001" + result)
    def disable_a1(iccid, result):
        return ("81E2910014BF3211A00C5A0A" + iccid + "8101FF00", "BF32038001" + result)
    fetch_lsi = ("801200000E", "D00C8103017900820281829201029000")
    reject_lsi = ("801400000C810301790082028281830130", "9000")
    accept_lsi = ("801400000C810301790082028281830100", "9000")
    with linux["mounted_exporter"](args.port, serve):
        linux["checks"]["check_sequence"]([
            a1_config, open_channel, isdr, lsi_profile,
            enable_a1(first_id, 0, False, "079000"), enable_a1(first_id, 3, False, "079000"),
            enable_a1(first_id, 2, True, "079000"), target, target_profile, management,
            ("807C0001", "9000"), target_profile, management,
            enable_a1(first_id, 2, True, "00910E"), fetch_lsi,
            # Port 0 awaits a response for port 2. A second session request
            # cannot replace it, but an immediate switch on port 1 can proceed.
            enable_a1(second_id, 1, True, "059000"), enable_a1(second_id, 1, False, "009000"),
            ("807C0001", "9000"), open_channel, select_file, ("01B000000A", second_id + "9000"),
            management, disable_a1(second_id, "009000"), reject_lsi,
            target, ("80F2000C", "9000"), management, enable_a1(first_id, 2, True, "00910E"),
            fetch_lsi, accept_lsi, target, ("80F2000C", "910B"),
            ("801200000B", "D0098103010104820281829000"),
            ("801400000C810301010482028281830100", "9000"), open_channel, select_file,
            ("01B000000A", first_id + "9000"), target_profile, management, disable_a1(first_id, "00910E"),
        ], "T=0")
    with sqlite3.connect(a1_db) as saved:
        assert saved.execute("SELECT port,hex(pending_iccid),pending_enable FROM card_ports "
                             "WHERE pending_iccid IS NOT NULL").fetchall() == [(2, first_id, 0)]
    with linux["mounted_exporter"](args.port, serve):
        linux["checks"]["check_sequence"]([
            a1_config, open_channel, isdr, enable_a1(first_id, 2, False, "009000"),
            enable_a1(second_id, 2, False, "009000"), target, open_channel, select_file,
            ("01B000000A", second_id + "9000"), management, enable_a1(first_id, 1, False, "009000"),
            ("807C0001", "9000"), open_channel, select_file, ("01B000000A", first_id + "9000"),
        ], "T=1")
    # SGP.22 §5.7.17: when CAT is initialised on port 2 the disable
    # requires a session request on port 0 before REFRESH on port 2.
    with linux["mounted_exporter"](args.port, serve):
        linux["checks"]["check_sequence"]([
            a1_config, open_channel, isdr, target, target_profile, management,
            disable_a1(second_id, "079000"), target, ("80F2000C", "9000"),
            open_channel, select_file, ("01B000000A", second_id + "9000"),
            management, lsi_profile, disable_a1(second_id, "00910E"),
            fetch_lsi, accept_lsi, target, ("80F2000C", "910B"),
            ("801200000B", "D0098103010104820281829000"),
            ("801400000C810301010482028281830100", "9000"),
        ], "T=1")
    with linux["mounted_exporter"](args.port, serve):
        linux["checks"]["check_sequence"]([
            a1_config, open_channel, isdr,
            ("81E2910007BF2D045C029F2400", "BF2D0AA008E3049F240101E3009000"),
            ("807C0001", "9000"), open_channel, select_file, ("01B000000A", first_id + "9000"),
        ], "T=1")
    print("MEP-A1 explicit target, LSI capability retry, REFRESH, cold recovery and replacement passed")
