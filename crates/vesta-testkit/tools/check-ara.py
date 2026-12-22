#!/usr/bin/env python3
"""Read the enabled Profile's ARA-M from a mounted Linux Vesta reader and compare its policy."""
import argparse
from pathlib import Path
import re
import subprocess
import sys

PCSC = Path(__file__).resolve().parents[2] / "vesta-ccid/tools/pcsc-client.py"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("policy", type=Path, help="binary FF40 file used with vesta ara-import")
    parser.add_argument("--page-size", type=int, default=256,
                        help="bytes requested per GET DATA command (1 through 256)")
    args = parser.parse_args()
    if not 1 <= args.page_size <= 256:
        parser.error("--page-size must be between 1 and 256")
    with args.policy.open("rb") as stream:
        policy = stream.read(65541)
    if not 3 <= len(policy) <= 65540 or policy[:2] != bytes.fromhex("ff40"):
        parser.error("expected an FF40-encoded rule set of at most 65540 bytes")

    commands = ["0070000001", "01A4040C09A00000015141434C00", "81CADF2107E405E60301010000"]
    expected = ["019000", "9000", "df2107e505e6030101009000"]
    for pos in range(0, len(policy), args.page_size):
        instruction = "81CAFF60" if pos else "81CAFF40"
        commands.append(instruction + f"{args.page_size % 256:02x}")
        expected.append(policy[pos:pos + args.page_size].hex() + "9000")
    commands.extend(["81CAFF6000", "81CADF2000", "81CADF2000", "00708001"])
    expected.append("6985")

    result = subprocess.run([sys.executable, PCSC, "scriptor", "-p", "T=1"],
                            input="\n".join(commands) + "\n", text=True, check=True,
                            stdout=subprocess.PIPE)
    # scriptor wraps long responses onto continuation lines before its status text.
    responses = [bytes.fromhex(raw) for raw in re.findall(
        r"^< ([A-Fa-f0-9\s]+?):", result.stdout, re.MULTILINE)]
    if len(responses) != len(commands):
        raise SystemExit("scriptor returned an unexpected response count")
    for index, data in enumerate(expected):
        if responses[index] != bytes.fromhex(data):
            raise SystemExit(f"unexpected response to APDU {index + 1} ({commands[index][:8]})")
    first, second, closed = responses[-3:]
    if (len(first) != 13 or first[:3] != bytes.fromhex("df2008")
            or first[-2:] != bytes.fromhex("9000") or first != second):
        raise SystemExit("invalid or unstable refresh tag")
    if closed != bytes.fromhex("9000"):
        raise SystemExit("logical channel close failed")
    print(f"ARA-M v1.1 verified via PC/SC, {len(policy)} FF40 bytes, refresh {first[3:-2].hex()}")


if __name__ == "__main__":
    main()
