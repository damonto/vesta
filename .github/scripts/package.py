"""Package a Vesta release built with --target. Run from the repository root."""
import argparse
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import tempfile


TARGETS = (
    "x86_64-unknown-linux-gnu",
    "aarch64-unknown-linux-gnu",
    "x86_64-pc-windows-msvc",
    "x86_64-pc-windows-gnu",
    "aarch64-apple-darwin",
)
SGP_VERSIONS = {"rsp-v2": "2.5.0", "rsp-v3": "3.1.0"}


def output(*command):
    return subprocess.check_output(command, text=True, encoding="utf-8").strip()


def windows_dependencies(binary):
    # LLVM comes with the Windows runner. Linux cross builds can use MinGW binutils.
    objdump = shutil.which("llvm-objdump") or shutil.which("x86_64-w64-mingw32-objdump")
    if not objdump and os.name == "nt":
        objdump = Path(os.environ["ProgramFiles"]) / "LLVM/bin/llvm-objdump.exe"
    if not objdump:
        raise SystemExit("Windows packaging requires LLVM or MinGW-w64 objdump")
    headers = output(objdump, "-f", "-p", binary)
    if not re.search(r"file format (?:coff|pei)-x86-64$", headers, re.MULTILINE):
        raise SystemExit("Expected a Windows x64 executable")
    libraries = re.findall(r"^\s*DLL Name: (.+)$", headers, re.MULTILINE)
    if not libraries:
        raise SystemExit("No Windows DLL imports found")
    return "\n".join(sorted(set(name.lower() for name in libraries)))


def dependencies(target, binary):
    if "-windows-" in target:
        libraries = windows_dependencies(binary)
    else:
        description = output("file", "-b", binary)
        machine = {
            "x86_64-unknown-linux-gnu": r"ELF 64-bit .*x86-64",
            "aarch64-unknown-linux-gnu": r"ELF 64-bit .*ARM aarch64",
            "aarch64-apple-darwin": r"Mach-O 64-bit .*arm64",
        }[target]
        if not re.search(machine, description):
            raise SystemExit(f"Binary does not match {target}: {description}")
        if "-linux-" in target:
            libraries = output("ldd", binary)
            if "not found" in libraries:
                raise SystemExit(f"Unresolved shared libraries:\n{libraries}")
            return libraries
        libraries = output(shutil.which("otool") or "llvm-otool", "-L", binary)
    if re.search(r"lib(?:ssl|crypto)[.-]", libraries, re.IGNORECASE):
        raise SystemExit(f"Expected statically linked OpenSSL:\n{libraries}")
    return libraries


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", choices=TARGETS)
    parser.add_argument("edition", choices=SGP_VERSIONS)
    parser.add_argument("identifier")
    parser.add_argument("output_dir", nargs="?", type=Path, default=Path("dist"))
    args = parser.parse_args()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]*", args.identifier):
        parser.error("invalid archive identifier")

    windows = "-windows-" in args.target
    desktop = windows or args.target.endswith("-darwin")
    executable = "vesta.exe" if windows else "vesta"
    metadata_args = ["cargo", "metadata", "--locked", "--offline", "--format-version", "1"]
    if desktop:
        metadata_args += ["--filter-platform", args.target, "--features", "vesta-host/vendored-openssl"]
    else:
        metadata_args.append("--no-deps")
    metadata = json.loads(output(*metadata_args))
    binary = Path(metadata["target_directory"]) / args.target / "release" / executable
    packages = {package["name"]: package for package in metadata["packages"]}
    version = packages["vesta-host"]["version"]
    libraries = dependencies(args.target, binary)
    compiler = output("rustc", "--version", "--verbose")
    if f"host: {args.target}" in compiler.splitlines():
        expected = f"vesta {version} (SGP.22 {SGP_VERSIONS[args.edition]})"
        if output(binary, "--version") != expected:
            raise SystemExit(f"Binary version does not match {expected}")

    name = f"vesta-{args.identifier}-{args.target}-{args.edition}"
    args.output_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=args.output_dir) as temp:
        folder = Path(temp) / name
        folder.mkdir()
        folder.chmod(0o755)
        for source in ("README.md", "LICENSE"):
            shutil.copyfile(source, folder / source)
        if desktop:
            license_path = Path(packages["openssl-src"]["manifest_path"]).parent / "openssl/LICENSE.txt"
            shutil.copyfile(license_path, folder / "LICENSE-OpenSSL.txt")
        system = Path("/etc/os-release").read_text() if platform.system() == "Linux" else platform.platform()
        (folder / "BUILD-INFO.txt").write_text(
            f"Package: vesta\nVersion: {version}\nIdentifier: {args.identifier}\n"
            f"Commit: {output('git', 'rev-parse', 'HEAD')}\nTarget: {args.target}\nRSP edition: {args.edition}\n"
            f"\nToolchain:\n{compiler}\n{output('cargo', '--version')}\n"
            f"\nBuild operating system:\n{system.rstrip()}\n\nDynamic library dependencies:\n{libraries}\n",
            encoding="utf-8",
        )
        for path in folder.iterdir():
            path.chmod(0o644)
        shutil.copyfile(binary, folder / executable)
        (folder / executable).chmod(0o755)
        archive = Path(shutil.make_archive(str(folder), "zip" if windows else "gztar", temp, name))
        archive.replace(args.output_dir / archive.name)


if __name__ == "__main__":
    main()
