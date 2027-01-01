"""Smoke-test a native release archive or inspect an Apple Silicon build on Linux."""
import argparse
import os
from pathlib import Path
import re
import shutil
import socket
import struct
import subprocess
import sys
import tarfile
import tempfile
import time

from package import SGP_VERSIONS, output


def release_tar_filter(member, destination):
    if member.name.endswith("/vesta") and (not member.isfile() or member.mode != 0o755):
        raise RuntimeError(f"{member.name} must be a regular file with mode 0755")
    return tarfile.data_filter(member, destination)


def unpack_package(archive, directory):
    if archive.suffix == ".zip":
        shutil.unpack_archive(archive, directory)
        executable = "vesta.exe"
    else:
        with tarfile.open(archive) as package:
            package.extractall(directory, filter=release_tar_filter)
        executable = "vesta"
    folder, = directory.iterdir()
    expected = {executable, "LICENSE", "BUILD-INFO.txt", "README.md"}
    if {p.name for p in folder.iterdir()} != expected:
        raise RuntimeError("Incomplete or unexpected release contents")
    return folder / executable


def check_macos(binary, deployment_target):
    description = output("file", "-b", binary)
    if not re.match(r"Mach-O 64-bit .*\barm64\b", description) or "executable" not in description:
        raise RuntimeError(f"Expected an Apple Silicon executable, found {description}")
    commands = output(shutil.which("otool") or "llvm-otool", "-l", binary)
    # PLATFORM_MACOS is 1 in the LC_BUILD_VERSION load command.
    platforms = re.findall(r"^\s*platform\s+(\S+)", commands.lower(), re.MULTILINE)
    if platforms not in (["1"], ["macos"]):
        raise RuntimeError(f"Expected a macOS executable, found platforms {platforms}")
    versions = re.findall(r"^\s*minos\s+(\S+)", commands, re.MULTILINE)
    if len(versions) != 1:
        raise RuntimeError(f"Expected one macOS deployment target, found {versions}")
    if deployment_target and versions[0] != deployment_target:
        raise RuntimeError(f"Expected macOS {deployment_target}, found {versions}")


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
    parser.add_argument("edition", choices=SGP_VERSIONS)
    parser.add_argument("version", help="expected vesta-cli package version")
    parser.add_argument("--inspect-macos", metavar="MIN_VERSION",
                        help="check the Mach-O deployment target without running the executable")
    args = parser.parse_args()
    if args.inspect_macos is not None and not args.archive.name.endswith(".tar.gz"):
        parser.error("--inspect-macos expects a macOS .tar.gz package")
    macos = sys.platform == "darwin" or args.inspect_macos is not None
    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory)
        binary = unpack_package(args.archive, work)
        info = (binary.parent / "BUILD-INFO.txt").read_text(encoding="utf-8")
        expected = {f"Version: {args.version}", f"RSP edition: {args.edition}"}
        if macos:
            expected.add("Target: aarch64-apple-darwin")
        missing = expected.difference(info.partition("\n\n")[0].splitlines())
        if missing:
            raise RuntimeError(f"BUILD-INFO.txt is missing {sorted(missing)}")
        if macos:
            check_macos(binary, args.inspect_macos or os.environ.get("MACOSX_DEPLOYMENT_TARGET"))
        if args.inspect_macos is not None:
            return
        reported = output(binary, "--version")
        if reported != f"vesta {args.version} (SGP.22 {SGP_VERSIONS[args.edition]})":
            raise RuntimeError(f"Unexpected package version: {reported}")
        subprocess.run([binary, "--help"], check=True)
        database = work / "vesta.redb"
        subprocess.run([binary, "init", database, "89049032123451234512345678901235",
                        "--certification-data", "1.3.6.1.4.1.32473/Package test", ""], check=True)
        check_reader(binary, database)


if __name__ == "__main__":
    main()
