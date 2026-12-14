"""Stage, bundle and verify Pyloros CLI prerelease/release archives."""

import argparse
import gzip
import hashlib
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import zipfile


NOTICE_FILES = ("LICENSE", "NOTICE", "THIRD_PARTY_NOTICES.md")
VALID_OS = ("linux", "darwin", "windows")
VALID_ARCH = ("amd64", "arm64")
RELEASE_TARGETS: tuple[tuple[str, str], ...] = (
    ("linux", "amd64"),
    ("linux", "arm64"),
    ("darwin", "arm64"),
    ("windows", "amd64"),
)
FIXED_EPOCH = 1704067200  # 2024-01-01T00:00:00Z
FIXED_ZIP_TIME = (2024, 1, 1, 0, 0, 0)
MAX_MANIFEST_BYTES = 1024 * 1024
MAX_MEMBER_BYTES = 128 * 1024 * 1024
VERSION_PATTERN = re.compile(
    r"project\s*\(\s*pyloros\s+VERSION\s+([0-9]+\.[0-9]+\.[0-9]+)\b"
)
SEMVER_PATTERN = re.compile(
    r"^(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
    r"(?:-(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
    r"(?:\.(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*)?$"
)
SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")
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


def resolve_release_version(repo_root: Path, requested_version: str | None) -> str:
    cmake_version = read_cmake_version(repo_root)
    if requested_version is None:
        return cmake_version
    if not SEMVER_PATTERN.fullmatch(requested_version):
        raise ValueError(
            f"Release version must be SemVer without leading 'v' (e.g. 0.2.0 or 0.2.0-rc.1), "
            f"got {requested_version!r}"
        )
    base_version = requested_version.split("-", maxsplit=1)[0]
    if base_version != cmake_version:
        raise ValueError(
            f"CMakeLists.txt version {cmake_version} does not match release version {requested_version}"
        )
    return requested_version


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


def _validate_regular_file(path: Path, label: str) -> None:
    if path.is_symlink():
        raise ValueError(f"{label} must not be a symlink: {path}")
    try:
        st = path.stat()
    except OSError as exc:
        raise ValueError(f"{label} not found: {path}") from exc
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"{label} is not a regular file: {path}")


def _validate_sha256(digest: str, label: str) -> str:
    normalized = digest.strip().lower()
    if not SHA256_PATTERN.fullmatch(normalized):
        raise ValueError(f"Invalid SHA-256 digest for {label}: {digest!r}")
    return normalized


def parse_checksums(path: Path) -> dict[str, str]:
    _validate_regular_file(path, "Checksums manifest")
    if path.stat().st_size > MAX_MANIFEST_BYTES:
        raise ValueError(f"Checksums manifest exceeds size limit: {path}")
    entries: dict[str, str] = {}
    for line_no, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not raw.strip():
            continue
        parts = raw.split("  ", maxsplit=1)
        if len(parts) != 2 or not SHA256_PATTERN.fullmatch(parts[0]):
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
    *,
    write_checksums: bool = True,
) -> tuple[Path, Path]:
    version = resolve_release_version(repo_root, expected_version)
    _validate_regular_file(binary_path, "Binary")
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
    if write_checksums:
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


def _read_bounded(stream, max_bytes: int, member_name: str, archive: Path) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = stream.read(65536)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise ValueError(
                f"Archive member {member_name!r} in {archive} exceeded {max_bytes} byte limit"
            )
        chunks.append(chunk)
    return b"".join(chunks)


def _extract_verified(
    archive: Path, expected: list[str], target_os: str, dest: Path
) -> None:
    if target_os == "windows":
        with zipfile.ZipFile(archive, "r") as zf:
            infos = zf.infolist()
            _validate_member_names([i.filename for i in infos], expected, archive)
            for info in infos:
                unix_mode = info.external_attr >> 16
                if info.is_dir() or (unix_mode & 0o170000) == 0o120000:
                    raise ValueError(
                        f"Unexpected directory or symlink entry {info.filename!r} in {archive}"
                    )
                if info.file_size > MAX_MEMBER_BYTES:
                    raise ValueError(
                        f"Oversized archive member {info.filename!r} in {archive}"
                    )
                with zf.open(info, "r") as handle:
                    data = _read_bounded(handle, MAX_MEMBER_BYTES, info.filename, archive)
                target = dest / info.filename
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
    else:
        with tarfile.open(archive, "r:gz") as tf:
            members = tf.getmembers()
            for member in members:
                if not member.isreg():
                    raise ValueError(
                        f"Non-regular archive member {member.name!r} in {archive}"
                    )
                if member.size > MAX_MEMBER_BYTES or (member.mode & 0o7000) != 0:
                    raise ValueError(
                        f"Invalid member size or special mode bits for {member.name!r} in {archive}"
                    )
            _validate_member_names([m.name for m in members], expected, archive)
            for member in members:
                extracted = tf.extractfile(member)
                if extracted is None:
                    raise ValueError(f"Could not read archive member {member.name!r}")
                data = _read_bounded(extracted, MAX_MEMBER_BYTES, member.name, archive)
                target = dest / member.name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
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


def run_extracted_binary(
    binary: Path,
    target_os: str,
    expected_version: str | None = None,
) -> None:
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

        if expected_version is not None:
            expected_base = expected_version.split("-", maxsplit=1)[0]
            version_res = subprocess.run(
                [str(binary), "--version"],
                cwd=run_dir,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            expected_line = f"pylorosctl {expected_base}"
            if version_res.returncode != 0 or version_res.stdout.strip() != expected_line:
                raise ValueError(
                    f"Extracted binary --version failed (rc={version_res.returncode}, "
                    f"expected {expected_line!r}): "
                    f"stdout={version_res.stdout!r} stderr={version_res.stderr!r}"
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
    expected_binary_sha256: str | None = None,
    extract_binary_to: Path | None = None,
    check_links: bool = False,
    run_binary: bool = False,
) -> str:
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

        actual_bin_sha = sha256_file(extracted_bin)
        if expected_binary_sha256 is not None:
            want_sha = _validate_sha256(expected_binary_sha256, f"{target_os}_{target_arch} binary")
            if actual_bin_sha != want_sha:
                raise ValueError(
                    f"Embedded binary SHA-256 mismatch in {archive.name}: "
                    f"expected {want_sha}, got {actual_bin_sha}"
                )

        if check_links:
            libs = check_dynamic_links(extracted_bin, target_os)
            for lib in libs:
                print(f"linked: {lib}")
        if run_binary:
            run_extracted_binary(extracted_bin, target_os, expected_version=version)
        if extract_binary_to is not None:
            extract_binary_to.mkdir(parents=True, mode=0o700, exist_ok=True)
            out_bin = extract_binary_to / binary_name(target_os)
            out_bin.write_bytes(extracted_bin.read_bytes())
            if target_os != "windows":
                os.chmod(out_bin, 0o755)
        return actual_bin_sha


def bundle_release(
    repo_root: Path,
    version: str,
    binaries: dict[tuple[str, str], Path],
    expected_binary_sha256: dict[tuple[str, str], str],
    out_dir: Path,
) -> tuple[Path, str]:
    resolved_version = resolve_release_version(repo_root, version)
    required = set(RELEASE_TARGETS)
    if set(binaries.keys()) != required or set(expected_binary_sha256.keys()) != required:
        raise ValueError(f"Release bundle requires exact targets {sorted(required)}")

    out_dir.mkdir(parents=True, exist_ok=True)
    archives: list[Path] = []
    for target_os, target_arch in RELEASE_TARGETS:
        bin_path = binaries[(target_os, target_arch)]
        _validate_regular_file(bin_path, f"{target_os}_{target_arch} binary")
        want_sha = _validate_sha256(
            expected_binary_sha256[(target_os, target_arch)],
            f"{target_os}_{target_arch} binary",
        )
        actual_sha = sha256_file(bin_path)
        if actual_sha != want_sha:
            raise ValueError(
                f"Transit digest mismatch for {target_os}_{target_arch} binary: "
                f"expected {want_sha}, got {actual_sha}"
            )
        archive_path, _ = stage_archive(
            repo_root,
            bin_path,
            target_os,
            target_arch,
            out_dir,
            resolved_version,
            write_checksums=False,
        )
        archives.append(archive_path)

    archives.sort(key=lambda item: item.name)
    lines = [f"{sha256_file(item)}  {item.name}" for item in archives]
    manifest_bytes = ("\n".join(lines) + "\n").encode("utf-8")
    checksums_path = out_dir / "checksums.txt"
    checksums_path.write_bytes(manifest_bytes)
    return checksums_path, hashlib.sha256(manifest_bytes).hexdigest()


def verify_bundle(
    bundle_dir: Path,
    version: str,
    expected_checksums_sha256: str,
    expected_binary_sha256: dict[tuple[str, str], str],
    *,
    extract_target: tuple[str, str] | None = None,
    extract_out: Path | None = None,
    check_links: bool = False,
    run_binary: bool = False,
) -> str:
    if not SEMVER_PATTERN.fullmatch(version):
        raise ValueError(f"Invalid release version: {version!r}")
    if (check_links or run_binary) and extract_target is None:
        raise ValueError("--check-links and --run-binary require --extract-target")
    if set(expected_binary_sha256.keys()) != set(RELEASE_TARGETS):
        raise ValueError(f"Expected binary SHA-256 digests for all targets {sorted(RELEASE_TARGETS)}")

    expected_archives = sorted(
        archive_name(version, target_os, target_arch) for target_os, target_arch in RELEASE_TARGETS
    )
    expected_files = {"checksums.txt", *expected_archives}

    entries = list(bundle_dir.iterdir())
    if (
        len(entries) != len(expected_files)
        or any(p.is_symlink() or not p.is_file() for p in entries)
        or {p.name for p in entries} != expected_files
    ):
        raise ValueError(
            f"Unexpected release bundle inventory in {bundle_dir}: {sorted(p.name for p in entries)}"
        )

    checksums_path = bundle_dir / "checksums.txt"
    want_manifest_sha = _validate_sha256(expected_checksums_sha256, "checksums.txt")
    actual_manifest_sha = sha256_file(checksums_path)
    if actual_manifest_sha != want_manifest_sha:
        raise ValueError(
            f"checksums.txt SHA-256 mismatch: expected {want_manifest_sha}, got {actual_manifest_sha}"
        )

    manifest = parse_checksums(checksums_path)
    if sorted(manifest.keys()) != expected_archives:
        raise ValueError(
            f"checksums.txt subjects mismatch: expected {expected_archives}, got {sorted(manifest.keys())}"
        )

    for target_os, target_arch in RELEASE_TARGETS:
        target = (target_os, target_arch)
        archive_path = bundle_dir / archive_name(version, target_os, target_arch)
        is_extract_target = extract_target == target
        verify_archive(
            archive_path,
            checksums_path,
            version,
            target_os,
            target_arch,
            expected_binary_sha256=expected_binary_sha256[target],
            extract_binary_to=extract_out if is_extract_target else None,
            check_links=check_links and is_extract_target,
            run_binary=run_binary and is_extract_target,
        )
    return actual_manifest_sha


def _parse_target(text: str) -> tuple[str, str]:
    parts = text.split("_", maxsplit=1)
    if len(parts) != 2 or (parts[0], parts[1]) not in RELEASE_TARGETS:
        raise ValueError(f"Unsupported release target: {text!r}")
    return parts[0], parts[1]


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
    verify_p.add_argument("--expected-binary-sha256", default=None)
    verify_p.add_argument("--check-links", action="store_true")
    verify_p.add_argument("--run-binary", action="store_true")

    bin_p = subparsers.add_parser("verify-binary", help="Verify link policy and execution of a single binary")
    bin_p.add_argument("--binary", type=Path, required=True)
    bin_p.add_argument("--os", dest="target_os", choices=VALID_OS, required=True)
    bin_p.add_argument("--expected-version", default=None)

    bundle_p = subparsers.add_parser("bundle", help="Package all release targets and unified checksums.txt")
    bundle_p.add_argument("--repo", type=Path, default=Path.cwd())
    bundle_p.add_argument("--version", required=True)
    bundle_p.add_argument("--out-dir", type=Path, required=True)
    bundle_p.add_argument("--linux-amd64-binary", type=Path, required=True)
    bundle_p.add_argument("--linux-amd64-sha256", required=True)
    bundle_p.add_argument("--linux-arm64-binary", type=Path, required=True)
    bundle_p.add_argument("--linux-arm64-sha256", required=True)
    bundle_p.add_argument("--darwin-arm64-binary", type=Path, required=True)
    bundle_p.add_argument("--darwin-arm64-sha256", required=True)
    bundle_p.add_argument("--windows-amd64-binary", type=Path, required=True)
    bundle_p.add_argument("--windows-amd64-sha256", required=True)

    vbundle_p = subparsers.add_parser("verify-bundle", help="Verify full release bundle inventory and hashes")
    vbundle_p.add_argument("--bundle-dir", type=Path, required=True)
    vbundle_p.add_argument("--version", required=True)
    vbundle_p.add_argument("--expected-checksums-sha256", required=True)
    vbundle_p.add_argument("--linux-amd64-sha256", required=True)
    vbundle_p.add_argument("--linux-arm64-sha256", required=True)
    vbundle_p.add_argument("--darwin-arm64-sha256", required=True)
    vbundle_p.add_argument("--windows-amd64-sha256", required=True)
    vbundle_p.add_argument("--extract-target", default=None)
    vbundle_p.add_argument("--extract-out", type=Path, default=None)
    vbundle_p.add_argument("--check-links", action="store_true")
    vbundle_p.add_argument("--run-binary", action="store_true")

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

    if args.command == "verify-binary":
        _validate_regular_file(args.binary, "Binary")
        for lib in check_dynamic_links(args.binary, args.target_os):
            print(f"linked: {lib}")
        run_extracted_binary(args.binary, args.target_os, expected_version=args.expected_version)
        print(f"sha256={sha256_file(args.binary)}")
        return 0

    if args.command == "bundle":
        _, manifest_sha = bundle_release(
            args.repo,
            args.version,
            {
                ("linux", "amd64"): args.linux_amd64_binary,
                ("linux", "arm64"): args.linux_arm64_binary,
                ("darwin", "arm64"): args.darwin_arm64_binary,
                ("windows", "amd64"): args.windows_amd64_binary,
            },
            {
                ("linux", "amd64"): args.linux_amd64_sha256,
                ("linux", "arm64"): args.linux_arm64_sha256,
                ("darwin", "arm64"): args.darwin_arm64_sha256,
                ("windows", "amd64"): args.windows_amd64_sha256,
            },
            args.out_dir,
        )
        print(f"checksums_sha256={manifest_sha}")
        return 0

    if args.command == "verify-bundle":
        target = _parse_target(args.extract_target) if args.extract_target else None
        manifest_sha = verify_bundle(
            args.bundle_dir,
            args.version,
            args.expected_checksums_sha256,
            {
                ("linux", "amd64"): args.linux_amd64_sha256,
                ("linux", "arm64"): args.linux_arm64_sha256,
                ("darwin", "arm64"): args.darwin_arm64_sha256,
                ("windows", "amd64"): args.windows_amd64_sha256,
            },
            extract_target=target,
            extract_out=args.extract_out,
            check_links=args.check_links,
            run_binary=args.run_binary,
        )
        print(f"checksums_sha256={manifest_sha}")
        return 0

    version = resolve_release_version(args.repo, args.expected_version)
    verify_archive(
        args.archive,
        args.checksums,
        version,
        args.target_os,
        args.target_arch,
        expected_binary_sha256=args.expected_binary_sha256,
        check_links=args.check_links,
        run_binary=args.run_binary,
    )
    print(f"Verified {args.archive.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
