"""Unit tests for Pyloros prerelease/release archive staging, bundling and verification."""

import hashlib
from pathlib import Path
import struct
import subprocess
import tarfile
import tempfile
import unittest
from unittest import mock
import zipfile

from stage_prerelease import (
    bundle_release,
    check_linux_ldd_output,
    check_pe_import_policy,
    parse_pe_imports,
    read_cmake_version,
    resolve_release_version,
    run_extracted_binary,
    sha256_file,
    stage_archive,
    verify_archive,
    verify_bundle,
)


def make_synthetic_pe64(dll_names: list[str]) -> bytes:
    """Build a minimal valid PE32+ image with one .rdata import section."""
    e_lfanew = 0x80
    opt_size = 240  # Standard PE32+ optional header with 16 data directories
    section_rva = 0x1000
    section_raw = 0x200

    # Build import descriptor array + NUL-terminated ASCII DLL names inside .rdata.
    desc_bytes_len = (len(dll_names) + 1) * 20
    name_offset = desc_bytes_len
    descriptors = bytearray()
    names_blob = bytearray()
    for name in dll_names:
        name_rva = section_rva + name_offset + len(names_blob)
        descriptors.extend(struct.pack("<5I", 0, 0, 0, name_rva, 1))
        names_blob.extend(name.encode("ascii") + b"\x00")
    descriptors.extend(b"\x00" * 20)
    rdata = bytes(descriptors + names_blob)

    image = bytearray(section_raw + len(rdata))
    image[0:2] = b"MZ"
    struct.pack_into("<I", image, 0x3C, e_lfanew)
    image[e_lfanew : e_lfanew + 4] = b"PE\x00\x00"
    coff = e_lfanew + 4
    struct.pack_into("<HHIIIHH", image, coff, 0x8664, 1, 0, 0, 0, opt_size, 0x22)
    opt = coff + 20
    struct.pack_into("<H", image, opt, 0x20B)  # PE32+
    struct.pack_into("<I", image, opt + 108, 16)  # NumberOfRvaAndSizes
    struct.pack_into("<II", image, opt + 112 + 8, section_rva, desc_bytes_len)  # Import table
    sec = opt + opt_size
    image[sec : sec + 8] = b".rdata\x00\x00"
    struct.pack_into("<IIII", image, sec + 8, len(rdata), section_rva, len(rdata), section_raw)
    image[section_raw : section_raw + len(rdata)] = rdata
    return bytes(image)


def make_fake_repo(root: Path, version: str = "0.2.0") -> None:
    (root / "CMakeLists.txt").write_text(
        f"cmake_minimum_required(VERSION 3.20)\nproject(pyloros VERSION {version} LANGUAGES CXX)\n",
        encoding="utf-8",
    )
    (root / "LICENSE").write_text("Apache License 2.0\n", encoding="utf-8")
    (root / "NOTICE").write_text("Pyloros\nCopyright 2026 Mateusz Klatt\n", encoding="utf-8")
    (root / "THIRD_PARTY_NOTICES.md").write_text("OpenSSL Apache-2.0\n", encoding="utf-8")


class StagePrereleaseTest(unittest.TestCase):
    def test_reads_cmake_version_and_validates_prerelease_semver(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            make_fake_repo(root, "0.2.0")
            self.assertEqual(read_cmake_version(root), "0.2.0")
            self.assertEqual(resolve_release_version(root, None), "0.2.0")
            self.assertEqual(resolve_release_version(root, "0.2.0"), "0.2.0")
            self.assertEqual(resolve_release_version(root, "0.2.0-rc.1"), "0.2.0-rc.1")
            for bad in ("v0.2.0", "0.2.1", "0.2.1-rc.1", "0.2.0-", "0.2.0+meta", "0.2.0-rc..1"):
                with self.subTest(version=bad):
                    with self.assertRaises(ValueError):
                        resolve_release_version(root, bad)

    def test_stage_and_verify_unix_archive_is_deterministic(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir()
            make_fake_repo(root)
            binary = Path(tmp) / "pylorosctl"
            binary.write_bytes(b"\x7fELFfake-binary")

            out1 = Path(tmp) / "out1"
            out2 = Path(tmp) / "out2"
            a1, c1 = stage_archive(root, binary, "darwin", "arm64", out1, "0.2.0-rc.1")
            a2, c2 = stage_archive(root, binary, "darwin", "arm64", out2, "0.2.0-rc.1")

            self.assertEqual(a1.name, "pyloros_0.2.0-rc.1_darwin_arm64.tar.gz")
            self.assertEqual(a1.read_bytes(), a2.read_bytes())
            self.assertEqual(c1.read_text(encoding="utf-8"), c2.read_text(encoding="utf-8"))
            bin_sha = verify_archive(
                a1, c1, "0.2.0-rc.1", "darwin", "arm64", expected_binary_sha256=sha256_file(binary)
            )
            self.assertEqual(bin_sha, sha256_file(binary))

    def test_stage_and_verify_windows_archive(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir()
            make_fake_repo(root)
            binary = Path(tmp) / "pylorosctl.exe"
            binary.write_bytes(b"MZfake-pe")

            out = Path(tmp) / "out"
            archive, checksums = stage_archive(root, binary, "windows", "amd64", out, "0.2.0")
            verify_archive(
                archive, checksums, "0.2.0", "windows", "amd64", expected_binary_sha256=sha256_file(binary)
            )

    def test_bundle_and_verify_bundle_full_matrix(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "repo"
            root.mkdir()
            make_fake_repo(root, "0.2.0")

            lin_dir = base / "in-linux"
            arm_dir = base / "in-linux-arm64"
            mac_dir = base / "in-macos"
            win_dir = base / "in-windows"
            for d in (lin_dir, arm_dir, mac_dir, win_dir):
                d.mkdir()
            lin_bin = lin_dir / "pylorosctl"
            arm_bin = arm_dir / "pylorosctl"
            mac_bin = mac_dir / "pylorosctl"
            win_bin = win_dir / "pylorosctl.exe"
            lin_bin.write_bytes(b"\x7fELFlinux-amd64")
            arm_bin.write_bytes(b"\x7fELFlinux-arm64")
            mac_bin.write_bytes(b"\xcf\xfa\xed\xfemacos")
            win_bin.write_bytes(b"MZwindows")

            binaries = {
                ("linux", "amd64"): lin_bin,
                ("linux", "arm64"): arm_bin,
                ("darwin", "arm64"): mac_bin,
                ("windows", "amd64"): win_bin,
            }
            digests = {k: sha256_file(v) for k, v in binaries.items()}

            bundle_dir = base / "bundle"
            checksums_path, manifest_sha = bundle_release(
                root, "0.2.0-rc.1", binaries, digests, bundle_dir
            )
            self.assertTrue(checksums_path.is_file())
            self.assertEqual(len(list(bundle_dir.iterdir())), 5)

            extract_dir = base / "extracted"
            verified_sha = verify_bundle(
                bundle_dir,
                "0.2.0-rc.1",
                manifest_sha,
                digests,
                extract_target=("windows", "amd64"),
                extract_out=extract_dir,
            )
            self.assertEqual(verified_sha, manifest_sha)
            self.assertEqual((extract_dir / "pylorosctl.exe").read_bytes(), b"MZwindows")

            with self.assertRaisesRegex(ValueError, "require --extract-target"):
                verify_bundle(bundle_dir, "0.2.0-rc.1", manifest_sha, digests, check_links=True)
            with self.assertRaisesRegex(ValueError, "require --extract-target"):
                verify_bundle(bundle_dir, "0.2.0-rc.1", manifest_sha, digests, run_binary=True)

            # Tampered embedded binary digest must be rejected.
            bad_digests = dict(digests)
            bad_digests[("linux", "arm64")] = "0" * 64
            with self.assertRaisesRegex(ValueError, "Embedded binary SHA-256 mismatch"):
                verify_bundle(bundle_dir, "0.2.0-rc.1", manifest_sha, bad_digests)

            # Extra unexpected file in bundle directory must be rejected.
            (bundle_dir / "stray.txt").write_text("oops", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "Unexpected release bundle inventory"):
                verify_bundle(bundle_dir, "0.2.0-rc.1", manifest_sha, digests)

    def test_bundle_rejects_transit_digest_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "repo"
            root.mkdir()
            make_fake_repo(root, "0.2.0")
            lin_bin = base / "pylorosctl"
            lin_bin.write_bytes(b"lin")
            win_bin = base / "pylorosctl.exe"
            win_bin.write_bytes(b"win")
            binaries = {
                ("linux", "amd64"): lin_bin,
                ("linux", "arm64"): lin_bin,
                ("darwin", "arm64"): lin_bin,
                ("windows", "amd64"): win_bin,
            }
            digests = {
                ("linux", "amd64"): "a" * 64,
                ("linux", "arm64"): sha256_file(lin_bin),
                ("darwin", "arm64"): sha256_file(lin_bin),
                ("windows", "amd64"): sha256_file(win_bin),
            }
            with self.assertRaisesRegex(ValueError, "Transit digest mismatch"):
                bundle_release(root, "0.2.0", binaries, digests, base / "out")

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

    def test_pe_import_parser_accepts_static_windows_binary_and_rejects_dynamic_runtime(self):
        static_pe = make_synthetic_pe64(["KERNEL32.dll", "WinSCard.dll", "CRYPT32.dll", "WS2_32.dll"])
        imports = parse_pe_imports(static_pe)
        self.assertEqual(imports, ["KERNEL32.dll", "WinSCard.dll", "CRYPT32.dll", "WS2_32.dll"])
        self.assertEqual(check_pe_import_policy(imports), imports)

        for forbidden in ("VCRUNTIME140.dll", "MSVCP140.dll", "ucrtbase.dll", "libcrypto-3-x64.dll"):
            with self.subTest(dll=forbidden):
                bad_pe = make_synthetic_pe64(["KERNEL32.dll", forbidden])
                with self.assertRaisesRegex(ValueError, "Disallowed dynamic Windows"):
                    check_pe_import_policy(parse_pe_imports(bad_pe))

    def test_linux_ldd_policy_rejects_dynamic_openssl_and_allows_arm64(self):
        good_x64 = (
            "\tlinux-vdso.so.1 (0x00007fff)\n"
            "\tlibpcsclite.so.1 => /lib/x86_64-linux-gnu/libpcsclite.so.1 (0x00007f00)\n"
            "\tlibc.so.6 => /lib/x86_64-linux-gnu/libc.so.6 (0x00007f01)\n"
        )
        self.assertEqual(len(check_linux_ldd_output(good_x64)), 3)

        good_arm64 = (
            "\tlinux-vdso.so.1 (0x0000ffff)\n"
            "\tlibpcsclite.so.1 => /lib/aarch64-linux-gnu/libpcsclite.so.1 (0x0000ff00)\n"
            "\tlibc.so.6 => /lib/aarch64-linux-gnu/libc.so.6 (0x0000ff01)\n"
        )
        self.assertEqual(len(check_linux_ldd_output(good_arm64)), 3)

        for bad_line in (
            "\tlibcrypto.so.3 => /lib/x86_64-linux-gnu/libcrypto.so.3 (0x00007f02)\n",
            "\tlibssl.so.3 => /lib/aarch64-linux-gnu/libssl.so.3 (0x0000ff02)\n",
        ):
            with self.subTest(line=bad_line.strip()):
                with self.assertRaisesRegex(ValueError, "Disallowed dynamic Linux OpenSSL"):
                    check_linux_ldd_output(good_x64 + bad_line)

    def test_run_extracted_binary_verifies_version_when_expected(self):
        def fake_run(cmd, **_kwargs):
            if cmd[1:] == ["--help"]:
                return subprocess.CompletedProcess(cmd, 0, "Usage: pylorosctl readers\n", "")
            if cmd[1:] == ["--version"]:
                return subprocess.CompletedProcess(cmd, 0, "pylorosctl 0.2.0\n", "")
            if cmd[1:] == ["emv", "challenge"]:
                return subprocess.CompletedProcess(cmd, 0, "0123abcd\n", "")
            return subprocess.CompletedProcess(cmd, 2, "", "unexpected")

        with mock.patch("stage_prerelease.subprocess.run", side_effect=fake_run):
            run_extracted_binary(Path("/fake/pylorosctl"), "linux", expected_version="0.2.0-rc.1")
            with self.assertRaisesRegex(ValueError, "--version failed"):
                run_extracted_binary(Path("/fake/pylorosctl"), "linux", expected_version="1.0.0")


if __name__ == "__main__":
    unittest.main()
