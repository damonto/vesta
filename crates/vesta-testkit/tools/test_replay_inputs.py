"""Synthetic inputs for local replay discovery."""

from pathlib import Path
import stat
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
import warnings
from zipfile import ZipFile, ZipInfo

from replay_inputs import EMPTY, PARTS, discover


class ReplayInputs(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def test_independent_cases_and_exact_counterparts(self):
        data = (b"profile", b"info", b"config")
        for name in ("same-a", "same-b"):
            folder = self.root / name / "inner"
            folder.mkdir(parents=True)
            for part, value in zip(PARTS, data):
                (folder / part).write_bytes(value)
        with ZipFile(self.root / "same-a.zip", "w") as archive:
            for part, value in zip(PARTS, data):
                archive.writestr("inner/" + part, value)
                archive.writestr("another/" + part, value)
        with ZipFile(self.root / "same-b.zip", "w") as archive:
            archive.writestr("same-b/inner/upp.der", b"new")
        self.assertEqual(discover(self.root), {
            Path("same-a/inner"): data,
            Path("same-b/inner"): data,
            Path("same-a.zip/another"): data,
            Path("same-b.zip/same-b/inner"): (b"new", None, None),
        })

    def test_zip_only_and_unsafe_members(self):
        link = ZipInfo("metadata.der")
        link.external_attr = (stat.S_IFLNK | 0o777) << 16
        with ZipFile(self.root / "only.ZIP", "w") as archive:
            archive.writestr("upp.der", b"input")
            archive.writestr(link, b"elsewhere")
            for prefix in ("../", "/", "C:/", "x\\", "x//", "./"):
                archive.writestr(prefix + "metadata.der", b"unsafe")
            archive.writestr("configure-isdp.der", b"first")
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", UserWarning)
                archive.writestr("configure-isdp.der", b"second")
        self.assertEqual(discover(self.root), {Path("only.ZIP"): (b"input", None, None)})
        self.assertEqual(len(list(self.root.iterdir())), 1)

    def test_incomplete_corrupt_and_oversized(self):
        (self.root / "empty").mkdir()
        (self.root / "other").symlink_to(self.root / "empty")
        (self.root / "bad.zip").write_bytes(b"bad")
        (self.root / "upp.der").write_bytes(b"large")
        (self.root / "metadata.der").symlink_to(self.root / "bad.zip")
        with ZipFile(self.root / "large.zip", "w") as archive:
            archive.writestr("upp.der", b"large")
        with patch("replay_inputs.MAX_PART", 4):
            self.assertEqual(discover(self.root), {
                Path(): EMPTY, Path("bad.zip"): EMPTY,
                Path("large.zip"): EMPTY, Path("empty"): EMPTY,
            })

    def test_unreadable_subtree_cannot_be_silently_skipped(self):
        def walk(base, *, followlinks, onerror=None):
            yield str(base), ["private"], list(PARTS)
            if onerror:
                onerror(PermissionError("unreadable capture directory"))

        with patch("replay_inputs.os.walk", walk), self.assertRaises(PermissionError):
            discover(self.root)


if __name__ == "__main__":
    unittest.main()
