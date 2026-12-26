"""Read only the three offline replay inputs. Never extract or execute a capture."""

import os
import stat
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZIP_STORED, BadZipFile, ZipFile
from zlib import error as ZlibError

PARTS = ("upp.der", "metadata.der", "configure-isdp.der")
EMPTY = (None,) * len(PARTS)
MAX_PART = 8 << 20
MAX_ARCHIVE = 32 << 20


def _read(path):
    try:
        if not path.is_symlink() and path.is_file() and path.stat().st_size <= MAX_PART:
            with path.open("rb") as stream:
                data = stream.read(MAX_PART + 1)
                if 0 < len(data) <= MAX_PART:
                    return data
    except OSError:
        pass
    return None


def _archive(path):
    """Index exact, unambiguous ZIP members by their directory inside the ZIP."""
    groups = {}
    remaining = MAX_ARCHIVE
    try:
        if path.stat().st_size > MAX_ARCHIVE:
            return {}
        with ZipFile(path) as archive:
            for entry in archive.infolist():
                name = entry.orig_filename
                if (
                    not entry.filename
                    or entry.is_dir()
                    or "\x00" in name
                    or "\\" in name
                    or ":" in name
                    or any(part in ("", ".", "..") for part in name.split("/"))
                ):
                    continue
                member = Path(name)
                if member.name not in PARTS:
                    continue
                group = groups.setdefault(member.parent, {})
                kind = stat.S_IFMT(entry.external_attr >> 16)
                if (
                    member.name in group
                    or kind not in (0, stat.S_IFREG)
                    or entry.flag_bits & 1
                    or entry.compress_type not in (ZIP_STORED, ZIP_DEFLATED)
                    or not 0 < entry.file_size <= min(MAX_PART, remaining)
                ):
                    group[member.name] = None
                    continue
                remaining -= entry.file_size
                with archive.open(entry) as stream:
                    data = stream.read(entry.file_size + 1)
                group[member.name] = data if len(data) == entry.file_size else None
    except (OSError, BadZipFile, EOFError, ValueError, NotImplementedError, ZlibError):
        return {}
    return {
        key: tuple(group.get(part) for part in PARTS) for key, group in groups.items()
    }


def discover(base: Path) -> dict[Path, tuple[bytes | None, ...]]:
    """Keep independent cases even when names share a prefix or bytes match elsewhere."""
    if base.is_symlink() or not base.is_dir():
        raise ValueError("expected a replay directory")
    directories = {}
    archives = []

    def unreadable(error):
        # An unscanned subtree can hide cases even if its siblings succeeded.
        raise error

    for root, _, files in os.walk(base, followlinks=False, onerror=unreadable):
        directory = Path(root)
        if any(part in files for part in PARTS):
            directories[directory.relative_to(base)] = tuple(
                _read(directory / part) for part in PARTS
            )
        archives.extend(
            directory / name for name in files if name.lower().endswith(".zip")
        )

    cases = directories.copy()
    for path in archives:
        if path.is_symlink() or not path.is_file():
            continue
        rel = path.relative_to(base)
        for inner, data in (_archive(path) or {Path(): EMPTY}).items():
            # Typical layouts are x.zip containing capture/... or x/capture/...
            counterparts = [rel.with_suffix("") / inner]
            if inner.parts and inner.parts[0] == rel.stem:
                counterparts.append(rel.parent / inner)
            if data == EMPTY or not any(directories.get(key) == data for key in counterparts):
                cases[rel / inner] = data

    covered = {key.parts[0] for key in cases if key.parts}
    for path in base.iterdir():
        if not path.is_symlink() and path.is_dir() and path.name not in covered:
            cases[Path(path.name)] = EMPTY
    return dict(sorted(cases.items()))
