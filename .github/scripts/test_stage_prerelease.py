"""Unit tests for Pyloros prerelease/release archive staging, bundling and verification."""

from contextlib import redirect_stdout
import hashlib
import io
import os
from pathlib import Path
import struct
import subprocess
import tarfile
import tempfile
import unittest
from unittest import mock
import zipfile

from stage_prerelease import (
    IMAGE_FILE_DLL,
    LINUX_PAM_TARGETS,
    PAM_MODULE_NAME,
    RELEASE_TARGETS,
    binary_name,
    bundle_release,
    check_linux_ldd_output,
    check_linux_pam_exports_output,
    check_linux_pam_ldd_output,
    check_linux_pam_program_headers,
    check_linux_pam_readelf_dynamic,
    check_linux_pam_version_needs,
    check_linux_sdk_ldd_output,
    check_macos_sdk_otool_output,
    check_pe_import_policy,
    check_no_test_hooks,
    check_windows_dll_pe,
    find_msvc_tool_dir,
    library_name,
    load_extracted_library,
    load_extracted_pam_module,
    main,
    pam_archive_stem,
    parse_pe_imports,
    read_cmake_version,
    release_archive_names,
    resolve_release_version,
    run_extracted_binary,
    sha256_file,
    stage_archive,
    stage_pam_archive,
    stage_sdk_archive,
    verify_archive,
    verify_bundle,
    verify_pam_archive,
    verify_sdk_archive,
    verify_windows_dll,
    WINDOWS_HOOK_INPUTS,
    verify_windows_static_mt_cmake_cache,
)


FROZEN_HEADER = Path(__file__).resolve().parents[2] / "include" / "pyloros" / "pyloros.h"
KERNEL32_DLL = "KERNEL32.dll"
DYNAMIC_WINDOWS_ERROR = "Disallowed dynamic Windows"
NON_MT_DIR_ERROR = "non-/MT runtime directory"


def make_synthetic_pe64(
    dll_names: list[str],
    *,
    characteristics: int = 0x22,
    machine: int = 0x8664,
    delay_import: tuple[int, int] = (0, 0),
) -> bytes:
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
    struct.pack_into("<HHIIIHH", image, coff, machine, 1, 0, 0, 0, opt_size, characteristics)
    opt = coff + 20
    struct.pack_into("<H", image, opt, 0x20B)  # PE32+
    struct.pack_into("<I", image, opt + 108, 16)  # NumberOfRvaAndSizes
    struct.pack_into("<II", image, opt + 112 + 8, section_rva, desc_bytes_len)  # Import table
    struct.pack_into("<II", image, opt + 112 + 13 * 8, *delay_import)  # Delay-load directory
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

            clean = binary.read_bytes()
            binary.write_bytes(clean + b"arm_next_accept_fault_for_tests")
            hooked, hooked_sums = stage_archive(root, binary, "windows", "amd64", Path(tmp) / "hooked", "0.2.0")
            with self.assertRaisesRegex(ValueError, "test-hook marker"):
                verify_archive(hooked, hooked_sums, "0.2.0", "windows", "amd64")
            binary.write_bytes(clean)

            out = Path(tmp) / "out"
            archive, checksums = stage_archive(root, binary, "windows", "amd64", out, "0.2.0")
            # sha256sum and shasum do not accept CRLF line endings.
            self.assertEqual(checksums.read_bytes(), f"{sha256_file(archive)}  {archive.name}\n".encode())
            verify_archive(
                archive, checksums, "0.2.0", "windows", "amd64", expected_binary_sha256=sha256_file(binary)
            )

    def _make_release_inputs(self, base: Path):
        root = base / "repo"
        root.mkdir()
        make_fake_repo(root, "0.2.0")
        header = root / "include" / "pyloros" / "pyloros.h"
        header.parent.mkdir(parents=True)
        header.write_bytes(FROZEN_HEADER.read_bytes())
        binaries, libraries, pam_modules = {}, {}, {}
        for target in RELEASE_TARGETS:
            directory = base / "_".join(target)
            directory.mkdir()
            for name, files in ((binary_name, binaries), (library_name, libraries)):
                files[target] = directory / name(target[0])
                files[target].write_bytes(f"{'_'.join(target)} {name(target[0])}".encode())
        for target in LINUX_PAM_TARGETS:
            pam_dir = base / f"pam_{target[0]}_{target[1]}"
            pam_dir.mkdir()
            pam_modules[target] = pam_dir / PAM_MODULE_NAME
            pam_modules[target].write_bytes(f"{'_'.join(target)} {PAM_MODULE_NAME}".encode())
        digests = [
            {k: sha256_file(v) for k, v in files.items()}
            for files in (binaries, libraries, pam_modules)
        ]
        return root, binaries, digests[0], libraries, digests[1], pam_modules, digests[2]

    def test_bundle_and_verify_bundle_full_matrix(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root, binaries, digests, libraries, lib_digests, pam_modules, pam_digests = (
                self._make_release_inputs(base)
            )
            version = "0.2.0-rc.1"
            bundle_dir = base / "bundle"
            checksums_path, manifest_sha = bundle_release(
                root,
                version,
                binaries,
                digests,
                libraries,
                lib_digests,
                pam_modules,
                pam_digests,
                bundle_dir,
            )
            self.assertEqual(
                {p.name for p in bundle_dir.iterdir()},
                {"checksums.txt", *release_archive_names(version)},
            )
            self.assertEqual(len(checksums_path.read_text(encoding="utf-8").splitlines()), 12)

            extract_dir = base / "extracted"
            verified_sha = verify_bundle(
                bundle_dir,
                version,
                manifest_sha,
                digests,
                lib_digests,
                pam_digests,
                extract_target=("windows", "amd64"),
                extract_out=extract_dir,
            )
            self.assertEqual(verified_sha, manifest_sha)
            self.assertEqual({p.name for p in extract_dir.iterdir()}, {"pylorosctl.exe", "pyloros.dll"})
            for files in (binaries, libraries):
                source = files[("windows", "amd64")]
                self.assertEqual((extract_dir / source.name).read_bytes(), source.read_bytes())

            linux_extract_dir = base / "extracted-linux"
            verify_bundle(
                bundle_dir,
                version,
                manifest_sha,
                digests,
                lib_digests,
                pam_digests,
                extract_target=("linux", "amd64"),
                extract_out=linux_extract_dir,
            )
            self.assertEqual(
                {p.name for p in linux_extract_dir.iterdir()},
                {"pylorosctl", "libpyloros.so", "pam_pyloros.so"},
            )

            for flag in ("check_links", "run_binary"):
                with self.assertRaisesRegex(ValueError, "require --extract-target"):
                    verify_bundle(
                        bundle_dir, version, manifest_sha, digests, lib_digests, pam_digests, **{flag: True}
                    )

            # Tampered embedded digests and missing digests must be rejected.
            bad = {("linux", "arm64"): "0" * 64}
            with self.assertRaisesRegex(ValueError, "Embedded binary SHA-256 mismatch"):
                verify_bundle(bundle_dir, version, manifest_sha, digests | bad, lib_digests, pam_digests)
            with self.assertRaisesRegex(ValueError, "Embedded SDK library SHA-256 mismatch"):
                verify_bundle(bundle_dir, version, manifest_sha, digests, lib_digests | bad, pam_digests)
            with self.assertRaisesRegex(ValueError, "Embedded Linux PAM module SHA-256 mismatch"):
                verify_bundle(bundle_dir, version, manifest_sha, digests, lib_digests, pam_digests | bad)
            with self.assertRaisesRegex(ValueError, "SDK library SHA-256 digests for all targets"):
                verify_bundle(bundle_dir, version, manifest_sha, digests, bad, pam_digests)
            with self.assertRaisesRegex(ValueError, "Linux PAM SHA-256 digests for all targets"):
                verify_bundle(bundle_dir, version, manifest_sha, digests, lib_digests, bad)

            # An extra file and a missing SDK or PAM archive must both be rejected.
            stray = bundle_dir / "stray.txt"
            stray.write_text("oops", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "Unexpected release bundle inventory"):
                verify_bundle(bundle_dir, version, manifest_sha, digests, lib_digests, pam_digests)
            stray.unlink()
            (bundle_dir / f"pyloros-pam_{version}_linux_amd64.tar.gz").unlink()
            with self.assertRaisesRegex(ValueError, "Unexpected release bundle inventory"):
                verify_bundle(bundle_dir, version, manifest_sha, digests, lib_digests, pam_digests)

    def test_bundle_cli_round_trip_covers_cli_and_sdk_archives(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root, binaries, digests, libraries, lib_digests, pam_modules, pam_digests = (
                self._make_release_inputs(base)
            )
            paths, shas = [], []
            for target in RELEASE_TARGETS:
                flag = f"--{target[0]}-{target[1]}"
                paths += [f"{flag}-binary", str(binaries[target]), f"{flag}-library", str(libraries[target])]
                shas += [f"{flag}-sha256", digests[target], f"{flag}-library-sha256", lib_digests[target]]
            for target in LINUX_PAM_TARGETS:
                flag = f"--{target[0]}-{target[1]}"
                paths += [f"{flag}-pam", str(pam_modules[target])]
                shas += [f"{flag}-pam-sha256", pam_digests[target]]
            common = ["--version", "0.2.0"]
            bundle_dir = str(base / "bundle")
            out = io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(main(["bundle", "--repo", str(root), *common, "--out-dir", bundle_dir, *paths, *shas]), 0)
            manifest_sha = out.getvalue().strip().removeprefix("checksums_sha256=")
            out = io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(
                    main(["verify-bundle", *common, "--bundle-dir", bundle_dir,
                          "--expected-checksums-sha256", manifest_sha, *shas]),
                    0,
                )
            self.assertEqual(out.getvalue().strip(), f"checksums_sha256={manifest_sha}")

    def test_sdk_archives_ship_only_the_frozen_header(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root, _, _, libraries, _, _, _ = self._make_release_inputs(base)
            dll = libraries[("windows", "amd64")]
            header = root / "include" / "pyloros" / "pyloros.h"
            crlf = header.read_bytes().replace(b"\n", b"\r\n")
            header.write_bytes(crlf)
            with self.assertRaisesRegex(ValueError, "does not match the frozen 1.0 header"):
                stage_sdk_archive(root, dll, "windows", "amd64", base / "out", "0.2.0")
            # An archive that was packed elsewhere with a CRLF header is rejected too.
            with mock.patch("stage_prerelease.check_sdk_header"):
                archive, checksums = stage_sdk_archive(root, dll, "windows", "amd64", base / "out", "0.2.0")
            with self.assertRaisesRegex(ValueError, "does not match the frozen 1.0 header"):
                verify_sdk_archive(archive, checksums, "0.2.0", "windows", "amd64")

    def test_bundle_rejects_transit_digest_mismatch_and_missing_library(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root, binaries, digests, libraries, lib_digests, pam_modules, pam_digests = (
                self._make_release_inputs(base)
            )
            out = base / "out"
            bad = {("linux", "amd64"): "a" * 64}
            with self.assertRaisesRegex(ValueError, "Transit digest mismatch for linux_amd64 binary"):
                bundle_release(
                    root, "0.2.0", binaries, digests | bad, libraries, lib_digests, pam_modules, pam_digests, out
                )
            with self.assertRaisesRegex(ValueError, "Transit digest mismatch for linux_amd64 SDK library"):
                bundle_release(
                    root, "0.2.0", binaries, digests, libraries, lib_digests | bad, pam_modules, pam_digests, out
                )
            with self.assertRaisesRegex(ValueError, "Transit digest mismatch for linux_amd64 Linux PAM module"):
                bundle_release(
                    root, "0.2.0", binaries, digests, libraries, lib_digests, pam_modules, pam_digests | bad, out
                )
            del libraries[("darwin", "arm64")]
            with self.assertRaisesRegex(ValueError, "requires a SDK library for exact targets"):
                bundle_release(
                    root, "0.2.0", binaries, digests, libraries, lib_digests, pam_modules, pam_digests, out
                )
            self.assertFalse(out.exists())

    def test_load_extracted_library_checks_the_reported_abi(self):
        library = Path("libpyloros.so")
        for returncode, stdout, accepted in ((0, "65536\n", True), (0, "65537\n", False), (1, "", False)):
            result = subprocess.CompletedProcess([], returncode, stdout, "")
            with mock.patch("stage_prerelease.subprocess.run", return_value=result):
                if accepted:
                    load_extracted_library(library, "linux")
                else:
                    with self.assertRaisesRegex(ValueError, "failed to load or reported the wrong ABI"):
                        load_extracted_library(library, "linux")
        # A file that is not a library fails in the real child process.
        with self.assertRaisesRegex(ValueError, "failed to load"):
            load_extracted_library(Path(__file__), "windows" if os.name == "nt" else "linux")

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

    def test_verify_rejects_pyloros_dll_inside_windows_cli_archive(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "pyloros_0.2.0_windows_amd64.zip"
            with zipfile.ZipFile(archive, "w") as zf:
                for rel in (
                    "pylorosctl.exe",
                    "pyloros.dll",
                    "LICENSE",
                    "NOTICE",
                    "THIRD_PARTY_NOTICES.md",
                ):
                    zf.writestr(f"pyloros_0.2.0_windows_amd64/{rel}", b"x")
            digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            checksums = Path(tmp) / "checksums.txt"
            checksums.write_text(f"{digest}  {archive.name}\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "members mismatch"):
                verify_archive(archive, checksums, "0.2.0", "windows", "amd64")

    def _make_fake_windows_build(
        self,
        base: Path,
        *,
        runtime: str = "MultiThreaded",
        openssl_static: str = "ON",
        openssl_static_rt: str = "ON",
        crypto_lib: str = "C:/Program Files/OpenSSL/lib/VC/x64/MT/libcrypto_static.lib",
        ssl_lib: str = "C:/Program Files/OpenSSL/lib/VC/x64/MT/libssl_static.lib",
        create_dumpbin: bool = True,
    ) -> tuple[Path, Path]:
        build_dir = base / "build"
        cmake_meta = build_dir / "CMakeFiles" / "3.31.6"
        cmake_meta.mkdir(parents=True)
        tool_dir = base / "msvc-bin"
        tool_dir.mkdir()
        compiler = tool_dir / "cl.exe"
        compiler.write_bytes(b"MZ")
        if create_dumpbin:
            (tool_dir / "dumpbin.exe").write_bytes(b"MZ")
        (cmake_meta / "CMakeCXXCompiler.cmake").write_text(
            f'set(CMAKE_CXX_COMPILER "{compiler.as_posix()}")\n',
            encoding="utf-8",
        )
        (build_dir / "CMakeCache.txt").write_text(
            "\n".join(
                [
                    "// Minimal Windows Release CMake cache",
                    f"CMAKE_MSVC_RUNTIME_LIBRARY:UNINITIALIZED={runtime}",
                    f"OPENSSL_USE_STATIC_LIBS:UNINITIALIZED={openssl_static}",
                    f"OPENSSL_MSVC_STATIC_RT:UNINITIALIZED={openssl_static_rt}",
                    f"LIB_EAY_RELEASE:FILEPATH={crypto_lib}",
                    f"SSL_EAY_RELEASE:FILEPATH={ssl_lib}",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        return build_dir, tool_dir

    def test_verify_windows_dll_accepts_static_mt_system_dlls_and_cli_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo = base / "repo"
            repo.mkdir()
            make_fake_repo(repo, "1.0.1")
            header = repo / "include" / "pyloros" / "pyloros.h"
            header.parent.mkdir(parents=True)
            header.write_text("#pragma once\n", encoding="utf-8")
            build_dir, tool_dir = self._make_fake_windows_build(base)
            dll_path = build_dir / "Release" / "pyloros.dll"
            for name in WINDOWS_HOOK_INPUTS:
                (build_dir / name).parent.mkdir(parents=True, exist_ok=True)
                (build_dir / name).write_bytes(b"object code")
            dll_path.write_bytes(
                make_synthetic_pe64(
                    [KERNEL32_DLL, "CRYPT32.dll", "WS2_32.dll", "ADVAPI32.dll"],
                    characteristics=0x22 | IMAGE_FILE_DLL,
                )
            )

            imports, resolved_tool_dir = verify_windows_dll(
                repo, build_dir, dll_path, expected_version="1.0.1-rc.1"
            )
            self.assertEqual(imports, [KERNEL32_DLL, "CRYPT32.dll", "WS2_32.dll", "ADVAPI32.dll"])
            self.assertEqual(resolved_tool_dir, tool_dir)

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = main(
                    [
                        "verify-windows-dll",
                        "--repo",
                        str(repo),
                        "--build-dir",
                        str(build_dir),
                        "--dll",
                        str(dll_path),
                        "--expected-version",
                        "1.0.1",
                    ]
                )
            self.assertEqual(rc, 0)
            lines = buf.getvalue().splitlines()
            self.assertIn("linked: WS2_32.dll", lines)
            self.assertEqual(lines[-1], f"compiler_dir={tool_dir.as_posix()}")

            for name in WINDOWS_HOOK_INPUTS:
                with self.subTest(name=name):
                    (build_dir / name).write_bytes(b"?set_resolver_for_tests@@")
                    with self.assertRaisesRegex(ValueError, "test-hook marker"):
                        verify_windows_dll(repo, build_dir, dll_path, expected_version="1.0.1")
                    (build_dir / name).unlink()
                    with self.assertRaisesRegex(ValueError, "Windows linker input"):
                        verify_windows_dll(repo, build_dir, dll_path, expected_version="1.0.1")
                    (build_dir / name).write_bytes(b"object code")

    def test_check_windows_dll_pe_rejects_md_openssl_pcsc_nonsystem_and_non_dll(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            dll_path = base / "pyloros.dll"

            for forbidden, pattern in (
                ("VCRUNTIME140.dll", DYNAMIC_WINDOWS_ERROR),
                ("MSVCP140.dll", DYNAMIC_WINDOWS_ERROR),
                ("ucrtbase.dll", DYNAMIC_WINDOWS_ERROR),
                ("api-ms-win-crt-runtime-l1-1-0.dll", DYNAMIC_WINDOWS_ERROR),
                ("libcrypto-3-x64.dll", DYNAMIC_WINDOWS_ERROR),
                ("libssl-3-x64.dll", DYNAMIC_WINDOWS_ERROR),
                ("WinSCard.dll", "Forbidden PC/SC or PAM"),
                ("custom_third_party.dll", "Non-system DLL import"),
            ):
                with self.subTest(dll=forbidden):
                    dll_path.write_bytes(
                        make_synthetic_pe64(
                            [KERNEL32_DLL, forbidden],
                            characteristics=0x22 | IMAGE_FILE_DLL,
                        )
                    )
                    with self.assertRaisesRegex(ValueError, pattern):
                        check_windows_dll_pe(dll_path)

            # Reject EXE image without IMAGE_FILE_DLL.
            dll_path.write_bytes(make_synthetic_pe64([KERNEL32_DLL], characteristics=0x22))
            with self.assertRaisesRegex(ValueError, "not a PE DLL"):
                check_windows_dll_pe(dll_path)

            # Reject non-x64 PE image.
            dll_path.write_bytes(
                make_synthetic_pe64(
                    [KERNEL32_DLL],
                    characteristics=0x22 | IMAGE_FILE_DLL,
                    machine=0x14C,
                )
            )
            with self.assertRaisesRegex(ValueError, "Expected PE32\\+ x64"):
                check_windows_dll_pe(dll_path)

            # Reject wrong filename and missing file.
            wrong_name = base / "other.dll"
            wrong_name.write_bytes(
                make_synthetic_pe64([KERNEL32_DLL], characteristics=0x22 | IMAGE_FILE_DLL)
            )
            with self.assertRaisesRegex(ValueError, "Expected Windows DLL named pyloros.dll"):
                check_windows_dll_pe(wrong_name)
            with self.assertRaisesRegex(ValueError, "Windows DLL not found"):
                check_windows_dll_pe(base / "missing" / "pyloros.dll")

    def test_pe_import_parser_and_dll_check_reject_non_empty_delay_load_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            dll_path = Path(tmp) / "pyloros.dll"
            for delay_entry in ((0x2000, 32), (0x2000, 0), (0, 32)):
                with self.subTest(delay_entry=delay_entry):
                    bad_exe = make_synthetic_pe64([KERNEL32_DLL], delay_import=delay_entry)
                    with self.assertRaisesRegex(ValueError, "delay-load import directory"):
                        parse_pe_imports(bad_exe)
                    dll_path.write_bytes(
                        make_synthetic_pe64(
                            [KERNEL32_DLL],
                            characteristics=0x22 | IMAGE_FILE_DLL,
                            delay_import=delay_entry,
                        )
                    )
                    with self.assertRaisesRegex(ValueError, "delay-load import directory"):
                        check_windows_dll_pe(dll_path)

    def test_verify_windows_cmake_cache_and_tool_dir_reject_invalid_configs(self):
        cases = (
            ({"runtime": "MultiThreadedDLL"}, "MultiThreaded"),
            ({"runtime": ""}, "MultiThreaded"),
            ({"openssl_static": "OFF"}, "OPENSSL_USE_STATIC_LIBS"),
            ({"openssl_static_rt": "OFF"}, "OPENSSL_MSVC_STATIC_RT"),
            (
                {"crypto_lib": "C:/Program Files/OpenSSL/lib/VC/x64/MD/libcrypto_static.lib"},
                NON_MT_DIR_ERROR,
            ),
            (
                {"ssl_lib": "C:/Program Files/OpenSSL/lib/VC/x64/MTd/libssl_static.lib"},
                NON_MT_DIR_ERROR,
            ),
            ({"crypto_lib": "C:/Program Files/OpenSSL/bin/libcrypto-3-x64.dll"}, "static .lib"),
            ({"ssl_lib": "SSL_EAY_RELEASE-NOTFOUND"}, "Missing static Release OpenSSL"),
        )
        for overrides, pattern in cases:
            with self.subTest(overrides=overrides), tempfile.TemporaryDirectory() as tmp:
                build_dir, _ = self._make_fake_windows_build(Path(tmp), **overrides)
                with self.assertRaisesRegex(ValueError, pattern):
                    verify_windows_static_mt_cmake_cache(build_dir)

        with tempfile.TemporaryDirectory() as tmp:
            build_dir, _ = self._make_fake_windows_build(Path(tmp), create_dumpbin=False)
            with self.assertRaisesRegex(ValueError, "dumpbin.exe not found"):
                find_msvc_tool_dir(build_dir)

        with tempfile.TemporaryDirectory() as tmp:
            empty_build = Path(tmp) / "empty"
            empty_build.mkdir()
            with self.assertRaisesRegex(ValueError, "CMakeFiles directory not found"):
                find_msvc_tool_dir(empty_build)

    def test_stage_and_verify_sdk_archives_across_unix_and_windows(self):
        sdk_version = "1.1.0"
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo = base / "repo"
            repo.mkdir()
            make_fake_repo(repo, sdk_version)
            header = repo / "include" / "pyloros" / "pyloros.h"
            header.parent.mkdir(parents=True)
            header.write_bytes(FROZEN_HEADER.read_bytes())

            # Deterministic macOS tar.gz SDK archive + CLI subcommands.
            dylib = base / "libpyloros.dylib"
            dylib.write_bytes(b"\xcf\xfa\xed\xfefake-dylib")
            a1, c1 = stage_sdk_archive(repo, dylib, "darwin", "arm64", base / "mac1", sdk_version)
            a2, c2 = stage_sdk_archive(repo, dylib, "darwin", "arm64", base / "mac2", sdk_version)
            self.assertEqual(a1.name, f"libpyloros_{sdk_version}_darwin_arm64.tar.gz")
            self.assertEqual(a1.read_bytes(), a2.read_bytes())
            self.assertEqual(c1.read_text(encoding="utf-8"), c2.read_text(encoding="utf-8"))
            lib_sha = verify_sdk_archive(
                a1,
                c1,
                sdk_version,
                "darwin",
                "arm64",
                expected_library_sha256=sha256_file(dylib),
                expected_header_path=header,
            )
            self.assertEqual(lib_sha, sha256_file(dylib))

            # Windows zip SDK archive with synthetic System32-only PE64 DLL + CLI flow.
            dll = base / "pyloros.dll"
            dll.write_bytes(
                make_synthetic_pe64(
                    [KERNEL32_DLL, "CRYPT32.dll", "WS2_32.dll"],
                    characteristics=0x22 | IMAGE_FILE_DLL,
                )
            )
            win_out = base / "win-sdk"
            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertEqual(
                    main(
                        [
                            "stage-sdk",
                            "--repo",
                            str(repo),
                            "--library",
                            str(dll),
                            "--os",
                            "windows",
                            "--arch",
                            "amd64",
                            "--out-dir",
                            str(win_out),
                        ]
                    ),
                    0,
                )
                win_archive = win_out / f"libpyloros_{sdk_version}_windows_amd64.zip"
                self.assertEqual(
                    main(
                        [
                            "verify-sdk",
                            "--repo",
                            str(repo),
                            "--archive",
                            str(win_archive),
                            "--checksums",
                            str(win_out / "checksums.txt"),
                            "--os",
                            "windows",
                            "--arch",
                            "amd64",
                            "--check-links",
                        ]
                    ),
                    0,
                )
            self.assertIn("sdk-linked: WS2_32.dll", buf.getvalue())

            # Reject test-hook symbols and unexpected CLI members inside SDK archive.
            tainted = base / "libpyloros.so"
            for hook in (b"set_runtime_overrides_for_tests", b"set_resolver_for_tests"):
                tainted.write_bytes(b"\x7fELF" + hook)
                with self.assertRaisesRegex(ValueError, "test-hook marker"):
                    check_no_test_hooks(tainted)
            bad_tar = base / f"libpyloros_{sdk_version}_linux_amd64.tar.gz"
            with tarfile.open(bad_tar, "w:gz") as tf:
                for rel in (
                    "libpyloros.so",
                    "pylorosctl",
                    "include/pyloros/pyloros.h",
                    "LICENSE",
                    "NOTICE",
                    "THIRD_PARTY_NOTICES.md",
                ):
                    src = base / Path(rel).name
                    src.write_bytes(b"ok")
                    tf.add(src, arcname=f"libpyloros_{sdk_version}_linux_amd64/{rel}")
            bad_sum = base / "bad-sdk-sum.txt"
            bad_sum.write_text(f"{sha256_file(bad_tar)}  {bad_tar.name}\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "members mismatch"):
                verify_sdk_archive(bad_tar, bad_sum, sdk_version, "linux", "amd64")

    def test_sdk_linux_and_macos_link_policies_enforce_static_openssl_and_no_pcsc(self):
        good_linux = (
            "\tlinux-vdso.so.1 (0x00007fff)\n"
            "\tlibstdc++.so.6 => /lib/x86_64-linux-gnu/libstdc++.so.6 (0x00007f00)\n"
            "\tlibc.so.6 => /lib/x86_64-linux-gnu/libc.so.6 (0x00007f01)\n"
        )
        self.assertEqual(len(check_linux_sdk_ldd_output(good_linux)), 3)
        for bad_dep in (
            "\tlibpcsclite.so.1 => /lib/x86_64-linux-gnu/libpcsclite.so.1 (0x00007f02)\n",
            "\tlibpam.so.0 => /lib/x86_64-linux-gnu/libpam.so.0 (0x00007f03)\n",
            "\tlibcrypto.so.3 => /lib/x86_64-linux-gnu/libcrypto.so.3 (0x00007f04)\n",
        ):
            with self.subTest(dep=bad_dep.strip()), self.assertRaises(ValueError):
                check_linux_sdk_ldd_output(good_linux + bad_dep)

        good_macos = (
            "libpyloros.dylib:\n"
            "\t@rpath/libpyloros.dylib (compatibility version 0.0.0, current version 0.0.0)\n"
            "\t/usr/lib/libc++.1.dylib (compatibility version 1.0.0, current version 1700.0.0)\n"
            "\t/usr/lib/libSystem.B.dylib (compatibility version 1.0.0, current version 1345.0.0)\n"
        )
        self.assertEqual(
            check_macos_sdk_otool_output(good_macos),
            ["/usr/lib/libc++.1.dylib", "/usr/lib/libSystem.B.dylib"],
        )
        for bad_macos_dep in (
            "\t/opt/homebrew/opt/openssl@3/lib/libcrypto.3.dylib (compatibility version 3.0.0)\n",
            "\t/System/Library/Frameworks/PCSC.framework/Versions/A/PCSC (compatibility version 1.0.0)\n",
            "\t/usr/local/lib/libcustom.dylib (compatibility version 1.0.0)\n",
        ):
            with self.subTest(dep=bad_macos_dep.strip()), self.assertRaises(ValueError):
                check_macos_sdk_otool_output(good_macos + bad_macos_dep)

        missing_id = (
            "libpyloros.dylib:\n"
            "\t/usr/lib/libc++.1.dylib (compatibility version 1.0.0)\n"
            "\t/usr/lib/libSystem.B.dylib (compatibility version 1.0.0)\n"
        )
        with self.assertRaisesRegex(ValueError, "install_name"):
            check_macos_sdk_otool_output(missing_id)

    def test_stage_and_verify_linux_pam_archive_and_elf_policies(self):
        pam_version = "1.2.0"
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo = base / "repo"
            repo.mkdir()
            make_fake_repo(repo, pam_version)

            with self.assertRaisesRegex(ValueError, "Unsupported Linux PAM target"):
                pam_archive_stem(pam_version, "darwin", "arm64")

            pam_mod = base / "pam_pyloros.so"
            pam_mod.write_bytes(b"\x7fELFfake-pam-module")
            wrong_name = base / "libpam_pyloros.so"
            wrong_name.write_bytes(b"\x7fELFfake")
            with self.assertRaisesRegex(ValueError, "Expected Linux PAM module named pam_pyloros.so"):
                stage_pam_archive(repo, wrong_name, "linux", "amd64", base / "bad-name", pam_version)

            a1, c1 = stage_pam_archive(repo, pam_mod, "linux", "amd64", base / "pam1", pam_version)
            a2, c2 = stage_pam_archive(repo, pam_mod, "linux", "amd64", base / "pam2", pam_version)
            self.assertEqual(a1.name, f"pyloros-pam_{pam_version}_linux_amd64.tar.gz")
            self.assertEqual(a1.read_bytes(), a2.read_bytes())
            self.assertEqual(c1.read_text(encoding="utf-8"), c2.read_text(encoding="utf-8"))
            pam_sha = verify_pam_archive(
                a1, c1, pam_version, "linux", "amd64", expected_pam_sha256=sha256_file(pam_mod)
            )
            self.assertEqual(pam_sha, sha256_file(pam_mod))

            # CLI stage-pam and verify-pam round-trip.
            cli_out = base / "pam-cli"
            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertEqual(
                    main(
                        [
                            "stage-pam",
                            "--repo",
                            str(repo),
                            "--pam",
                            str(pam_mod),
                            "--os",
                            "linux",
                            "--arch",
                            "arm64",
                            "--out-dir",
                            str(cli_out),
                        ]
                    ),
                    0,
                )
                arm_archive = cli_out / f"pyloros-pam_{pam_version}_linux_arm64.tar.gz"
                self.assertEqual(
                    main(
                        [
                            "verify-pam",
                            "--repo",
                            str(repo),
                            "--archive",
                            str(arm_archive),
                            "--checksums",
                            str(cli_out / "checksums.txt"),
                            "--os",
                            "linux",
                            "--arch",
                            "arm64",
                            "--expected-pam-sha256",
                            sha256_file(pam_mod),
                        ]
                    ),
                    0,
                )
            self.assertIn("Verified PAM", buf.getvalue())

        # ELF dynamic section, ldd, exports, version-needs, and RTLD_NOW load checks.
        good_dyn = (
            " 0x0000000000000001 (NEEDED) Shared library: [libpam.so.0]\n"
            " 0x0000000000000001 (NEEDED) Shared library: [libpcsclite.so.1]\n"
            " 0x0000000000000001 (NEEDED) Shared library: [libssl.so.3]\n"
            " 0x0000000000000001 (NEEDED) Shared library: [libcrypto.so.3]\n"
            " 0x0000000000000001 (NEEDED) Shared library: [libstdc++.so.6]\n"
            " 0x0000000000000001 (NEEDED) Shared library: [libgcc_s.so.1]\n"
            " 0x0000000000000001 (NEEDED) Shared library: [libc.so.6]\n"
            " 0x0000000000000001 (NEEDED) Shared library: [ld-linux-x86-64.so.2]\n"
            " 0x000000000000001e (FLAGS) BIND_NOW\n"
            " 0x000000006ffffffb (FLAGS_1) Flags: NOW NODELETE\n"
        )
        self.assertEqual(len(check_linux_pam_readelf_dynamic(good_dyn)), 8)
        with self.assertRaisesRegex(ValueError, "RPATH/RUNPATH"):
            check_linux_pam_readelf_dynamic(good_dyn + " 0x0000001d (RUNPATH) Library runpath: [/tmp]\n")
        with self.assertRaisesRegex(ValueError, "Disallowed DT_NEEDED"):
            check_linux_pam_readelf_dynamic(
                good_dyn + " 0x00000001 (NEEDED) Shared library: [libcustom.so.1]\n"
            )
        with self.assertRaisesRegex(ValueError, "BIND_NOW / NOW"):
            check_linux_pam_readelf_dynamic(good_dyn.replace("BIND_NOW", "STATIC_TLS").replace("NOW ", ""))
        with self.assertRaisesRegex(ValueError, "DF_1_NODELETE"):
            check_linux_pam_readelf_dynamic(good_dyn.replace("NODELETE", ""))

        good_ldd = (
            "\tlinux-vdso.so.1 (0x00007fff)\n"
            "\tlibpam.so.0 => /usr/lib/x86_64-linux-gnu/libpam.so.0 (0x00007f01)\n"
            "\tlibpcsclite.so.1 => /usr/lib/x86_64-linux-gnu/libpcsclite.so.1 (0x00007f02)\n"
            "\tlibssl.so.3 => /usr/lib/x86_64-linux-gnu/libssl.so.3 (0x00007f03)\n"
            "\tlibcrypto.so.3 => /usr/lib/x86_64-linux-gnu/libcrypto.so.3 (0x00007f04)\n"
            "\tlibc.so.6 => /lib/x86_64-linux-gnu/libc.so.6 (0x00007f05)\n"
        )
        self.assertEqual(len(check_linux_pam_ldd_output(good_ldd)), 6)
        with self.assertRaisesRegex(ValueError, "Unresolved Linux PAM"):
            check_linux_pam_ldd_output(good_ldd + "\tlibfoo.so.1 => not found\n")
        with self.assertRaisesRegex(ValueError, "Unexpected Linux PAM library path"):
            check_linux_pam_ldd_output(good_ldd + "\tlibssl.so.3 => /opt/openssl/libssl.so.3 (0x1)\n")
        with self.assertRaisesRegex(ValueError, "Unexpected Linux PAM library path"):
            check_linux_pam_ldd_output(good_ldd + "\tlibssl.so.3 => /lib-local/libssl.so.3 (0x1)\n")
        with self.assertRaisesRegex(ValueError, "Unexpected Linux PAM library path"):
            check_linux_pam_ldd_output(
                good_ldd + "\tlibssl.so.3 => /usr/lib/../opt/libssl.so.3 (0x1)\n"
            )
        with self.assertRaisesRegex(ValueError, "Unexpected standalone Linux PAM library path"):
            check_linux_pam_ldd_output(good_ldd + "\t/opt/custom-loader.so (0x1)\n")
        self.assertEqual(
            len(check_linux_pam_ldd_output(good_ldd + "\t/lib64/ld-linux-x86-64.so.2 (0x1)\n")),
            7,
        )
        with self.assertRaisesRegex(ValueError, "missing required shared libraries"):
            check_linux_pam_ldd_output("\tlibc.so.6 => /lib/x86_64-linux-gnu/libc.so.6 (0x1)\n")

        check_linux_pam_program_headers("  GNU_RELRO      0x071110 0x071110 0x071110\n")
        with self.assertRaisesRegex(ValueError, "PT_GNU_RELRO"):
            check_linux_pam_program_headers("  LOAD           0x000000 0x000000 0x000000\n")
        with self.assertRaisesRegex(ValueError, "PT_GNU_RELRO"):
            check_linux_pam_program_headers(
                "  LOAD           0x000000 0x000000 0x000000\n   01     .GNU_RELRO .data\n"
            )

        self.assertEqual(
            check_linux_pam_exports_output("pam_sm_setcred T 100 d5\npam_sm_authenticate T 200 300\n"),
            ["pam_sm_authenticate", "pam_sm_setcred"],
        )
        with self.assertRaisesRegex(ValueError, "Unexpected dynamic exports"):
            check_linux_pam_exports_output("pam_sm_authenticate T 200 300\nextra_sym T 300 10\n")
        with self.assertRaisesRegex(ValueError, "type T"):
            check_linux_pam_exports_output("pam_sm_setcred D 100 8\npam_sm_authenticate T 200 300\n")

        good_ver = (
            "  0x0050:   Name: LIBPAM_EXTENSION_1.0  Flags: none  Version: 24\n"
            "  0x0060:   Name: LIBPAM_1.0  Flags: none  Version: 21\n"
            "  0x0080:   Name: OPENSSL_3.0.0  Flags: none  Version: 5\n"
            "  0x00c0:   Name: GLIBCXX_3.4.32  Flags: none  Version: 25\n"
            "  0x0200:   Name: GLIBC_2.38  Flags: none  Version: 14\n"
        )
        check_linux_pam_version_needs(good_ver)
        for bad_ver, err_re in (
            ("  0x01: Name: GLIBC_2.40  Flags: none\n", "GLIBC_2.40 above Ubuntu 24.04"),
            ("  0x01: Name: GLIBCXX_3.4.33  Flags: none\n", "GLIBCXX_3.4.33 above Ubuntu 24.04"),
            ("  0x01: Name: OPENSSL_3.2.0  Flags: none\n", "OPENSSL_3.2.0 outside OpenSSL 3.0"),
            ("  0x01: Name: LIBPAM_2.0  Flags: none\n", "Unexpected Linux-PAM symbol version"),
        ):
            with self.subTest(bad_ver=bad_ver.strip()), self.assertRaisesRegex(ValueError, err_re):
                check_linux_pam_version_needs(good_ver + bad_ver)
        with self.assertRaisesRegex(ValueError, "missing expected LIBPAM_1.0"):
            check_linux_pam_version_needs("  0x01: Name: GLIBC_2.34  Flags: none\n")

        for rc, out, ok in ((0, "pam_ok\n", True), (0, "bad\n", False), (1, "", False)):
            proc = subprocess.CompletedProcess([], rc, out, "")
            with mock.patch("stage_prerelease.subprocess.run", return_value=proc):
                if ok:
                    load_extracted_pam_module(Path("pam_pyloros.so"))
                else:
                    with self.assertRaisesRegex(ValueError, "failed RTLD_NOW load"):
                        load_extracted_pam_module(Path("pam_pyloros.so"))


if __name__ == "__main__":
    unittest.main()
