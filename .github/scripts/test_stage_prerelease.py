"""Unit tests for Pyloros prerelease archive staging and verification."""

import hashlib
from pathlib import Path
import tarfile
import tempfile
import unittest
import zipfile

from stage_prerelease import (
    read_cmake_version,
    stage_archive,
    verify_archive,
)


def make_fake_repo(root: Path, version: str = "0.2.0") -> None:
    (root / "CMakeLists.txt").write_text(
        f"cmake_minimum_required(VERSION 3.20)\nproject(pyloros VERSION {version} LANGUAGES CXX)\n",
        encoding="utf-8",
    )
    (root / "LICENSE").write_text("Apache License 2.0\n", encoding="utf-8")
    (root / "NOTICE").write_text("Pyloros\nCopyright 2026 Mateusz Klatt\n", encoding="utf-8")
    (root / "THIRD_PARTY_NOTICES.md").write_text("OpenSSL Apache-2.0\n", encoding="utf-8")


class StagePrereleaseTest(unittest.TestCase):
    def test_reads_cmake_version(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            make_fake_repo(root, "0.2.0")
            self.assertEqual(read_cmake_version(root), "0.2.0")

    def test_stage_and_verify_unix_archive_is_deterministic(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir()
            make_fake_repo(root)
            binary = Path(tmp) / "pylorosctl"
            binary.write_bytes(b"\x7fELFfake-binary")

            out1 = Path(tmp) / "out1"
            out2 = Path(tmp) / "out2"
            a1, c1 = stage_archive(root, binary, "darwin", "arm64", out1, "0.2.0")
            a2, c2 = stage_archive(root, binary, "darwin", "arm64", out2, "0.2.0")

            self.assertEqual(a1.read_bytes(), a2.read_bytes())
            self.assertEqual(c1.read_text(encoding="utf-8"), c2.read_text(encoding="utf-8"))
            verify_archive(a1, c1, "0.2.0", "darwin", "arm64")

    def test_stage_and_verify_windows_archive(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir()
            make_fake_repo(root)
            binary = Path(tmp) / "pylorosctl.exe"
            binary.write_bytes(b"MZfake-pe")

            out = Path(tmp) / "out"
            archive, checksums = stage_archive(root, binary, "windows", "amd64", out, "0.2.0")
            verify_archive(archive, checksums, "0.2.0", "windows", "amd64")

    def test_verify_rejects_checksum_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir()
            make_fake_repo(root)
            binary = Path(tmp) / "pylorosctl"
            binary.write_bytes(b"bin")
            archive, checksums = stage_archive(root, binary, "linux", "amd64", Path(tmp) / "out")
            checksums.write_text(f"{'0' * 64}  {archive.name}\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "Checksum mismatch"):
                verify_archive(archive, checksums, "0.2.0", "linux", "amd64")

    def test_verify_rejects_extra_member_such_as_pam_module(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir()
            make_fake_repo(root)
            archive = Path(tmp) / "pyloros_0.2.0_linux_amd64.tar.gz"
            with tarfile.open(archive, "w:gz") as tf:
                for rel in ("pylorosctl", "LICENSE", "NOTICE", "THIRD_PARTY_NOTICES.md", "pam_pyloros.so"):
                    src = Path(tmp) / rel
                    src.write_text("x", encoding="utf-8")
                    tf.add(src, arcname=f"pyloros_0.2.0_linux_amd64/{rel}")
            digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            checksums = Path(tmp) / "checksums.txt"
            checksums.write_text(f"{digest}  {archive.name}\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "members mismatch"):
                verify_archive(archive, checksums, "0.2.0", "linux", "amd64")

    def test_verify_rejects_symlink_and_path_traversal(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "pyloros_0.2.0_linux_amd64.tar.gz"
            with tarfile.open(archive, "w:gz") as tf:
                info = tarfile.TarInfo("pyloros_0.2.0_linux_amd64/pylorosctl")
                info.type = tarfile.SYMTYPE
                info.linkname = "/bin/sh"
                tf.addfile(info)
            digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            checksums = Path(tmp) / "checksums.txt"
            checksums.write_text(f"{digest}  {archive.name}\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "Non-regular"):
                verify_archive(archive, checksums, "0.2.0", "linux", "amd64")

            zpath = Path(tmp) / "pyloros_0.2.0_windows_amd64.zip"
            with zipfile.ZipFile(zpath, "w") as zf:
                zf.writestr("../evil.exe", b"x")
            zdigest = hashlib.sha256(zpath.read_bytes()).hexdigest()
            zsum = Path(tmp) / "zsum.txt"
            zsum.write_text(f"{zdigest}  {zpath.name}\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "Unsafe archive member"):
                verify_archive(zpath, zsum, "0.2.0", "windows", "amd64")


if __name__ == "__main__":
    unittest.main()
