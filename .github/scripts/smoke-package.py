"""Run the packaged binary on its native OS and check the USB/IP export."""
import argparse
from pathlib import Path
import re
import shutil
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time


def check_reader(binary, database):
    log = database.with_suffix(".log")
    with log.open("wb") as output:
        reader = subprocess.Popen([
            binary, "serve", database, "--listen-address", "127.0.0.1:0"
        ], stderr=output)
    try:
        deadline = time.monotonic() + 20
        while True:
            messages = log.read_bytes()
            if reader.poll() is not None:
                raise RuntimeError(f"Reader exited with status {reader.returncode}: {messages!r}")
            listener = re.search(rb"USB/IP listening on 127\.0\.0\.1:(\d+)\r?\n", messages)
            if listener:
                break
            if time.monotonic() >= deadline:
                raise TimeoutError(f"Reader did not start: {messages!r}")
            time.sleep(0.1)
        stream = socket.create_connection(("127.0.0.1", int(listener[1])), timeout=3)
        with stream, stream.makefile("rb") as response:
            stream.sendall(struct.pack(">HHI", 0x0111, 0x8005, 0))
            header = response.read(12)
            if header != struct.pack(">HHII", 0x0111, 5, 0, 1):
                raise RuntimeError(f"Unexpected USB/IP device list: {header!r}")
            device = response.read(312)
            if len(device) != 312 or device[256:288].rstrip(b"\0") != b"1-1":
                raise RuntimeError(f"Unexpected USB/IP device: {device!r}")
            if response.read(4) != bytes([0x0b, 0, 0, 0]):
                raise RuntimeError("Expected a CCID interface")
    finally:
        reader.kill()
        reader.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("edition", choices=["rsp-v2", "rsp-v3"])
    parser.add_argument("version", help="expected vesta-host package version")
    args = parser.parse_args()
    sgp_version = "2.5.0" if args.edition == "rsp-v2" else "3.1.0"
    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory)
        shutil.unpack_archive(args.archive, work)
        folder, = work.iterdir()
        executable = "vesta.exe" if args.archive.suffix == ".zip" else "vesta"
        expected = {executable, "LICENSE", "BUILD-INFO.txt", "README.md"}
        if sys.platform in {"darwin", "win32"}:
            expected.add("LICENSE-OpenSSL.txt")
        if {p.name for p in folder.iterdir()} != expected:
            raise RuntimeError("Incomplete or unexpected release contents")
        binary = folder / executable
        if args.archive.suffix != ".zip" and stat.S_IMODE(binary.stat().st_mode) != 0o755:
            raise RuntimeError("Packaged executable has unexpected permissions")
        reported = subprocess.check_output([binary, "--version"], text=True).strip()
        if reported != f"vesta {args.version} (SGP.22 {sgp_version})":
            raise RuntimeError(f"Unexpected package version: {reported}")
        subprocess.run([binary, "--help"], check=True)
        database = work / "card.db"
        subprocess.run([binary, "init", database, "89049032123451234512345678901235",
                        "--certification-data", "1.3.6.1.4.1.32473/Package test", ""], check=True)
        check_reader(binary, database)


if __name__ == "__main__":
    main()
