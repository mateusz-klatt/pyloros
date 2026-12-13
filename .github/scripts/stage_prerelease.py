"""Stage and verify unsigned Pyloros CLI prerelease archives."""

import argparse
import gzip
import hashlib
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tarfile
import tempfile
import zipfile


NOTICE_FILES = ("LICENSE", "NOTICE", "THIRD_PARTY_NOTICES.md")
VALID_OS = ("linux", "darwin", "windows")
VALID_ARCH = ("amd64", "arm64")
FIXED_EPOCH = 1704067200  # 2024-01-01T00:00:00Z
FIXED_ZIP_TIME = (2024, 1, 1, 0, 0, 0)
VERSION_PATTERN = re.compile(
    r"project\s*\(\s*pyloros\s+VERSION\s+([0-9]+\.[0-9]+\.[0-9]+)\b"
)
HEX_CHALLENGE_PATTERN = re.compile(r"^[0-9a-f]{8}$")
DISALLOWED_WINDOWS_IMPORT_PREFIXES = (
    "libcrypto",
    "libssl",
    "vcruntime",
    "msvcp",
    "ucrtbase",
    "api-ms-win-crt-",
    "concrt",
    "vcomp",
)
DISALLOWED_LINUX_LIBRARY_PREFIXES = ("libcrypto", "libssl")


def read_cmake_version(repo_root: Path) -> str:
    cmake_lists = repo_root / "CMakeLists.txt"
    text = cmake_lists.read_text(encoding="utf-8")
    match = VERSION_PATTERN.search(text)
    if not match:
        raise ValueError(f"Could not find pyloros VERSION in {cmake_lists}")
    return match.group(1)


def binary_name(target_os: str) -> str:
    return "pylorosctl.exe" if target_os == "windows" else "pylorosctl"


def archive_stem(version: str, target_os: str, target_arch: str) -> str:
    return f"pyloros_{version}_{target_os}_{target_arch}"


def archive_name(version: str, target_os: str, target_arch: str) -> str:
    ext = "zip" if target_os == "windows" else "tar.gz"
    return f"{archive_stem(version, target_os, target_arch)}.{ext}"


def expected_members(version: str, target_os: str, target_arch: str) -> list[str]:
    stem = archive_stem(version, target_os, target_arch)
    names = [binary_name(target_os), *NOTICE_FILES]
    return sorted(f"{stem}/{name}" for name in names)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def parse_checksums(path: Path) -> dict[str, str]:
    entries: dict[str, str] = {}
    for line_no, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not raw.strip():
            continue
        parts = raw.split("  ", maxsplit=1)
        if len(parts) != 2 or not re.fullmatch(r"[0-9a-f]{64}", parts[0]):
            raise ValueError(f"Malformed checksum line {line_no} in {path}")
        digest, name = parts
        if name in entries:
            raise ValueError(f"Duplicate checksum entry for {name} in {path}")
        entries[name] = digest
    if not entries:
        raise ValueError(f"No checksum entries found in {path}")
    return entries


def stage_archive(
    repo_root: Path,
    binary_path: Path,
    target_os: str,
    target_arch: str,
    out_dir: Path,
    expected_version: str | None = None,
) -> tuple[Path, Path]:
    version = read_cmake_version(repo_root)
    if expected_version and version != expected_version:
        raise ValueError(
            f"CMakeLists.txt version {version} does not match expected {expected_version}"
        )
    if not binary_path.is_file():
        raise ValueError(f"Binary not found: {binary_path}")
    expected_bin = binary_name(target_os)
    if binary_path.name != expected_bin:
        raise ValueError(f"Expected binary named {expected_bin}, got {binary_path.name}")

    files: list[tuple[str, Path, int]] = []
    stem = archive_stem(version, target_os, target_arch)
    files.append((f"{stem}/{expected_bin}", binary_path, 0o755))
    for notice in NOTICE_FILES:
        notice_path = repo_root / notice
        if not notice_path.is_file() or notice_path.stat().st_size == 0:
            raise ValueError(f"Required notice file missing or empty: {notice_path}")
        files.append((f"{stem}/{notice}", notice_path, 0o644))
    files.sort(key=lambda item: item[0])

    out_dir.mkdir(parents=True, exist_ok=True)
    archive_path = out_dir / archive_name(version, target_os, target_arch)

    if target_os == "windows":
        with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for member, src, mode in files:
                info = zipfile.ZipInfo(filename=member, date_time=FIXED_ZIP_TIME)
                info.compress_type = zipfile.ZIP_DEFLATED
                info.create_system = 3  # Unix permissions metadata
                info.external_attr = (0o100000 | mode) << 16
                zf.writestr(info, src.read_bytes())
    else:
        with archive_path.open("wb") as raw_out:
            with gzip.GzipFile(filename="", mode="wb", fileobj=raw_out, mtime=0) as gz:
                with tarfile.open(fileobj=gz, mode="w", format=tarfile.PAX_FORMAT) as tf:
                    for member, src, mode in files:
                        data = src.read_bytes()
                        info = tarfile.TarInfo(name=member)
                        info.size = len(data)
                        info.mode = mode
                        info.uid = 0
                        info.gid = 0
                        info.uname = ""
                        info.gname = ""
                        info.mtime = FIXED_EPOCH
                        with src.open("rb") as src_handle:
                            tf.addfile(info, src_handle)

    checksums_path = out_dir / "checksums.txt"
    digest = sha256_file(archive_path)
    checksums_path.write_text(f"{digest}  {archive_path.name}\n", encoding="utf-8")
    return archive_path, checksums_path


def _validate_member_names(actual: list[str], expected: list[str], archive: Path) -> None:
    if len(actual) != len(set(actual)):
        raise ValueError(f"Duplicate entries in {archive}")
    for name in actual:
        if name.startswith("/") or name.startswith("\\") or ".." in Path(name).parts:
            raise ValueError(f"Unsafe archive member path {name!r} in {archive}")
    if sorted(actual) != expected:
        raise ValueError(
            f"Archive members mismatch in {archive}: expected {expected}, got {sorted(actual)}"
        )


def _extract_verified(
    archive: Path, expected: list[str], target_os: str, dest: Path
) -> None:
    if target_os == "windows":
        with zipfile.ZipFile(archive, "r") as zf:
            infos = zf.infolist()
            _validate_member_names([i.filename for i in infos], expected, archive)
            for info in infos:
                if info.is_dir():
                    raise ValueError(f"Unexpected directory entry {info.filename} in {archive}")
                target = dest / info.filename
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(zf.read(info.filename))
    else:
        with tarfile.open(archive, "r:gz") as tf:
            members = tf.getmembers()
            for member in members:
                if not member.isreg():
                    raise ValueError(
                        f"Non-regular archive member {member.name!r} in {archive}"
                    )
            _validate_member_names([m.name for m in members], expected, archive)
            for member in members:
                extracted = tf.extractfile(member)
                if extracted is None:
                    raise ValueError(f"Could not read archive member {member.name!r}")
                target = dest / member.name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(extracted.read())
                os.chmod(target, member.mode & 0o777)


def parse_pe_imports(data: bytes) -> list[str]:
    """Return imported DLL names from a PE32/PE32+ binary."""
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise ValueError("Invalid Windows PE header (missing MZ signature)")
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 24 > len(data) or data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        raise ValueError("Invalid Windows PE signature")
    coff = e_lfanew + 4
    _, num_sections, _, _, _, opt_size, _ = struct.unpack_from("<HHIIIHH", data, coff)
    opt = coff + 20
    if opt + opt_size > len(data) or opt_size < 112:
        raise ValueError("Truncated Windows PE optional header")
    magic = struct.unpack_from("<H", data, opt)[0]
    if magic == 0x20B:  # PE32+
        dd_count_off, dd_off = opt + 108, opt + 112
    elif magic == 0x10B:  # PE32
        dd_count_off, dd_off = opt + 92, opt + 96
    else:
        raise ValueError(f"Unsupported Windows PE optional header magic: 0x{magic:x}")
    num_rva = struct.unpack_from("<I", data, dd_count_off)[0]
    if num_rva < 2 or dd_off + 16 > opt + opt_size:
        raise ValueError("Windows PE binary has no import data directory")
    import_rva, import_size = struct.unpack_from("<II", data, dd_off + 8)
    if import_rva == 0 or import_size == 0:
        raise ValueError("Windows PE import directory is empty")

    sections: list[tuple[int, int, int, int]] = []
    sec_table = opt + opt_size
    if sec_table + num_sections * 40 > len(data):
        raise ValueError("Truncated Windows PE section table")
    for idx in range(num_sections):
        sec_off = sec_table + idx * 40
        vsize, vaddr, rsize, rptr = struct.unpack_from("<IIII", data, sec_off + 8)
        sections.append((vaddr, vsize, rsize, rptr))

    def rva_to_offset(rva: int) -> int:
        for vaddr, vsize, rsize, rptr in sections:
            span = max(vsize, rsize)
            if vaddr <= rva < vaddr + span:
                delta = rva - vaddr
                if delta < rsize and rptr + delta < len(data):
                    return rptr + delta
        raise ValueError(f"Unmapped Windows PE RVA 0x{rva:x}")

    pos = rva_to_offset(import_rva)
    imports: list[str] = []
    while pos + 20 <= len(data):
        orig_first, ts, fwd, name_rva, first_thunk = struct.unpack_from("<5I", data, pos)
        if orig_first == 0 and ts == 0 and fwd == 0 and name_rva == 0 and first_thunk == 0:
            break
        name_off = rva_to_offset(name_rva)
        end = data.find(b"\x00", name_off)
        if end < 0:
            raise ValueError("Unterminated DLL name in Windows PE import table")
        imports.append(data[name_off:end].decode("ascii"))
        pos += 20
    if not imports:
        raise ValueError("Windows PE import table listed zero DLLs")
    return imports


def check_pe_import_policy(imports: list[str]) -> list[str]:
    for dll in imports:
        lower = dll.lower()
        if any(lower.startswith(prefix) for prefix in DISALLOWED_WINDOWS_IMPORT_PREFIXES):
            raise ValueError(f"Disallowed dynamic Windows runtime/OpenSSL import: {dll}")
    return imports


def check_linux_ldd_output(output: str) -> list[str]:
    libs = [line.strip() for line in output.splitlines() if line.strip()]
    for line in libs:
        if "not found" in line:
            raise ValueError(f"Unresolved Linux shared library dependency: {line}")
        soname = line.split("=>", maxsplit=1)[0].strip().split(" ", maxsplit=1)[0]
        if any(soname.startswith(prefix) for prefix in DISALLOWED_LINUX_LIBRARY_PREFIXES):
            raise ValueError(f"Disallowed dynamic Linux OpenSSL dependency: {line}")
        if "=>" in line:
            resolved = line.split("=>", maxsplit=1)[1].strip().split(" ", maxsplit=1)[0]
            if resolved and not (
                resolved.startswith("/lib") or resolved.startswith("/usr/lib")
            ):
                raise ValueError(f"Unexpected Linux library path: {line}")
    return libs


def check_dynamic_links(binary: Path, target_os: str) -> list[str]:
    if target_os == "darwin":
        result = subprocess.run(
            ["otool", "-L", str(binary)],
            check=True,
            capture_output=True,
            text=True,
        )
        libs = []
        for line in result.stdout.splitlines()[1:]:
            dep = line.strip().split(" (", maxsplit=1)[0]
            if not dep:
                continue
            libs.append(dep)
            if not (dep.startswith("/System/Library/") or dep.startswith("/usr/lib/")):
                raise ValueError(f"Disallowed non-system macOS library dependency: {dep}")
        return libs

    if target_os == "linux":
        result = subprocess.run(
            ["ldd", str(binary)],
            check=True,
            capture_output=True,
            text=True,
        )
        return check_linux_ldd_output(result.stdout)

    if target_os == "windows":
        return check_pe_import_policy(parse_pe_imports(binary.read_bytes()))

    return []


def sanitized_env(target_os: str) -> dict[str, str]:
    if target_os == "windows":
        sysroot = os.environ.get("SystemRoot", r"C:\Windows")
        return {
            "SystemRoot": sysroot,
            "PATH": f"{sysroot}\\System32;{sysroot}",
            "TEMP": os.environ.get("TEMP", tempfile.gettempdir()),
            "TMP": os.environ.get("TMP", tempfile.gettempdir()),
        }
    return {
        "PATH": "/usr/bin:/bin",
        "LC_ALL": "C",
    }


def run_extracted_binary(binary: Path, target_os: str) -> None:
    env = sanitized_env(target_os)
    with tempfile.TemporaryDirectory(prefix="pyloros-run-") as run_dir:
        help_res = subprocess.run(
            [str(binary), "--help"],
            cwd=run_dir,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        if help_res.returncode != 0 or "Usage: pylorosctl" not in help_res.stdout:
            raise ValueError(
                f"Extracted binary --help failed (rc={help_res.returncode}): "
                f"stdout={help_res.stdout!r} stderr={help_res.stderr!r}"
            )

        challenge_res = subprocess.run(
            [str(binary), "emv", "challenge"],
            cwd=run_dir,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        token = challenge_res.stdout.strip()
        if challenge_res.returncode != 0 or not HEX_CHALLENGE_PATTERN.fullmatch(token):
            raise ValueError(
                f"Extracted binary emv challenge failed (rc={challenge_res.returncode}): "
                f"stdout={challenge_res.stdout!r} stderr={challenge_res.stderr!r}"
            )


def verify_archive(
    archive: Path,
    checksums: Path,
    version: str,
    target_os: str,
    target_arch: str,
    *,
    check_links: bool = False,
    run_binary: bool = False,
) -> None:
    expected_name = archive_name(version, target_os, target_arch)
    if archive.name != expected_name:
        raise ValueError(f"Expected archive named {expected_name}, got {archive.name}")

    manifest = parse_checksums(checksums)
    if archive.name not in manifest:
        raise ValueError(f"{archive.name} missing from {checksums}")
    actual_sha = sha256_file(archive)
    if actual_sha != manifest[archive.name]:
        raise ValueError(
            f"Checksum mismatch for {archive.name}: expected {manifest[archive.name]}, got {actual_sha}"
        )

    expected = expected_members(version, target_os, target_arch)
    with tempfile.TemporaryDirectory(prefix="pyloros-verify-") as tmp:
        dest = Path(tmp)
        _extract_verified(archive, expected, target_os, dest)
        stem = archive_stem(version, target_os, target_arch)
        for notice in NOTICE_FILES:
            notice_file = dest / stem / notice
            if not notice_file.is_file() or notice_file.stat().st_size == 0:
                raise ValueError(f"Extracted notice file missing or empty: {notice_file}")
        extracted_bin = dest / stem / binary_name(target_os)
        if not extracted_bin.is_file():
            raise ValueError(f"Extracted binary missing: {extracted_bin}")
        if target_os != "windows" and not os.access(extracted_bin, os.X_OK):
            raise ValueError(f"Extracted binary is not executable: {extracted_bin}")
        if check_links:
            libs = check_dynamic_links(extracted_bin, target_os)
            for lib in libs:
                print(f"linked: {lib}")
        if run_binary:
            run_extracted_binary(extracted_bin, target_os)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    stage_p = subparsers.add_parser("stage", help="Create a staged CLI archive and checksums.txt")
    stage_p.add_argument("--repo", type=Path, default=Path.cwd())
    stage_p.add_argument("--binary", type=Path, required=True)
    stage_p.add_argument("--os", dest="target_os", choices=VALID_OS, required=True)
    stage_p.add_argument("--arch", dest="target_arch", choices=VALID_ARCH, required=True)
    stage_p.add_argument("--out-dir", type=Path, required=True)
    stage_p.add_argument("--expected-version", default=None)

    verify_p = subparsers.add_parser("verify", help="Verify archive hash, contents, links and execution")
    verify_p.add_argument("--repo", type=Path, default=Path.cwd())
    verify_p.add_argument("--archive", type=Path, required=True)
    verify_p.add_argument("--checksums", type=Path, required=True)
    verify_p.add_argument("--os", dest="target_os", choices=VALID_OS, required=True)
    verify_p.add_argument("--arch", dest="target_arch", choices=VALID_ARCH, required=True)
    verify_p.add_argument("--expected-version", default=None)
    verify_p.add_argument("--check-links", action="store_true")
    verify_p.add_argument("--run-binary", action="store_true")

    args = parser.parse_args(argv)
    if args.command == "stage":
        archive, checksums = stage_archive(
            args.repo,
            args.binary,
            args.target_os,
            args.target_arch,
            args.out_dir,
            args.expected_version,
        )
        print(f"Staged {archive.name} ({checksums.name})")
        return 0

    version = args.expected_version or read_cmake_version(args.repo)
    verify_archive(
        args.archive,
        args.checksums,
        version,
        args.target_os,
        args.target_arch,
        check_links=args.check_links,
        run_binary=args.run_binary,
    )
    print(f"Verified {args.archive.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
