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
SDK_HEADER_RELPATH = "include/pyloros/pyloros.h"
PAM_MODULE_NAME = "pam_pyloros.so"
PAM_MODULE_RELPATH = f"lib/pyloros/{PAM_MODULE_NAME}"
# Every test hook has this suffix, so a new one needs no entry here. The search works only while
# a file keeps its symbol names: not after strip, and not in an MSVC EXE or DLL. Release builds
# are safe because PYLOROS_TEST_HOOKS is off; this is a second check.
TEST_HOOK_MARKER = b"_for_tests"
# MSVC keeps symbol names in object files and static libraries, so Windows builds check these.
# Add the file here when another source gets its first test hook.
WINDOWS_HOOK_INPUTS = (
    "pyloros.dir/Release/c_api.obj",
    "pyloros.dir/Release/c_api_transport.obj",
    "Release/pyloros_remote_client.lib",
    "Release/pyloros_remote_config.lib",
    "Release/pyloros_remote_transport.lib",
)
VALID_OS = ("linux", "darwin", "windows")
VALID_ARCH = ("amd64", "arm64")
RELEASE_TARGETS: tuple[tuple[str, str], ...] = (
    ("linux", "amd64"),
    ("linux", "arm64"),
    ("darwin", "amd64"),
    ("darwin", "arm64"),
    ("windows", "amd64"),
)
LINUX_PAM_TARGETS: tuple[tuple[str, str], ...] = (
    ("linux", "amd64"),
    ("linux", "arm64"),
)
REQUIRED_LINUX_PAM_SONAMES = frozenset(
    {
        "libpam.so.0",
        "libpcsclite.so.1",
        "libssl.so.3",
        "libcrypto.so.3",
        "libc.so.6",
    }
)
ALLOWED_LINUX_PAM_NEEDED = frozenset(
    {
        *REQUIRED_LINUX_PAM_SONAMES,
        "libstdc++.so.6",
        "libgcc_s.so.1",
        "libm.so.6",
        "libpthread.so.0",
        "libdl.so.2",
        "ld-linux-x86-64.so.2",
        "ld-linux-aarch64.so.1",
    }
)
EXPECTED_PAM_EXPORTS = ("pam_sm_authenticate", "pam_sm_setcred")
ALLOWED_LINUX_LIB_DIR_PREFIXES = ("/lib/", "/lib64/", "/usr/lib/", "/usr/lib64/")
ALLOWED_LINUX_VDSO_NAMES = frozenset({"linux-vdso.so.1", "linux-gate.so.1"})
MAX_LINUX_PAM_GLIBC = (2, 39)
MAX_LINUX_PAM_GLIBCXX = (3, 4, 32)
MAX_LINUX_PAM_OPENSSL = (3, 0, 99)
NEEDED_TAG_PATTERN = re.compile(r"\(NEEDED\).*\[([^\]]+)\]")
GNU_RELRO_PHDR_PATTERN = re.compile(r"^\s*GNU_RELRO\s+0x[0-9a-fA-F]+")
VERSION_NEED_NAME_PATTERN = re.compile(r"\bName:\s+([A-Z0-9_]+)_([0-9]+(?:\.[0-9]+)+)\b")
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
DISALLOWED_SDK_LIBRARY_SUBSTRINGS = (
    "pcsc.framework",
    "pcsclite",
    "pcsc",
    "winscard",
    "libpam",
    "libssl",
    "libcrypto",
)
MACOS_SDK_INSTALL_NAME = "@rpath/libpyloros.dylib"
SDK_ABI_VERSION = 0x00010000  # PYLOROS_ABI_V1_0
# The C ABI 1.0 header is frozen; every SDK archive ships these exact bytes.
SDK_HEADER_SHA256 = "3658113f89737a6a729fed95d00d111c83b8eeab5e18026baea500ad1dc61c4e"
WINDOWS_DLL_NAME = "pyloros.dll"
IMAGE_FILE_MACHINE_AMD64 = 0x8664
IMAGE_FILE_DLL = 0x2000
ALLOWED_WINDOWS_DLL_SYSTEM_IMPORTS = frozenset(
    {
        "advapi32.dll",
        "bcrypt.dll",
        "bcryptprimitives.dll",
        "crypt32.dll",
        "gdi32.dll",
        "iphlpapi.dll",
        "kernel32.dll",
        "ntdll.dll",
        "ole32.dll",
        "rpcrt4.dll",
        "secur32.dll",
        "user32.dll",
        "ws2_32.dll",
    }
)
DISALLOWED_WINDOWS_DLL_IMPORT_SUBSTRINGS = ("winscard", "pcsclite", "pcsc", "libpam")
CMAKE_TRUTHY_VALUES = frozenset({"1", "on", "true", "yes"})
CMAKE_CXX_COMPILER_PATTERN = re.compile(
    r'^set\s*\(\s*CMAKE_CXX_COMPILER\s+"([^"]+)"\s*\)$'
)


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


def library_name(target_os: str) -> str:
    if target_os == "windows":
        return WINDOWS_DLL_NAME
    if target_os == "darwin":
        return "libpyloros.dylib"
    return "libpyloros.so"


def archive_stem(version: str, target_os: str, target_arch: str) -> str:
    return f"pyloros_{version}_{target_os}_{target_arch}"


def archive_name(version: str, target_os: str, target_arch: str) -> str:
    ext = "zip" if target_os == "windows" else "tar.gz"
    return f"{archive_stem(version, target_os, target_arch)}.{ext}"


def expected_members(version: str, target_os: str, target_arch: str) -> list[str]:
    stem = archive_stem(version, target_os, target_arch)
    names = [binary_name(target_os), *NOTICE_FILES]
    return sorted(f"{stem}/{name}" for name in names)


def sdk_archive_stem(version: str, target_os: str, target_arch: str) -> str:
    return f"libpyloros_{version}_{target_os}_{target_arch}"


def sdk_archive_name(version: str, target_os: str, target_arch: str) -> str:
    ext = "zip" if target_os == "windows" else "tar.gz"
    return f"{sdk_archive_stem(version, target_os, target_arch)}.{ext}"


def expected_sdk_members(version: str, target_os: str, target_arch: str) -> list[str]:
    stem = sdk_archive_stem(version, target_os, target_arch)
    names = [library_name(target_os), SDK_HEADER_RELPATH, *NOTICE_FILES]
    return sorted(f"{stem}/{name}" for name in names)


def pam_archive_stem(version: str, target_os: str, target_arch: str) -> str:
    if (target_os, target_arch) not in LINUX_PAM_TARGETS:
        raise ValueError(f"Unsupported Linux PAM target: {target_os}_{target_arch}")
    return f"pyloros-pam_{version}_{target_os}_{target_arch}"


def pam_archive_name(version: str, target_os: str, target_arch: str) -> str:
    return f"{pam_archive_stem(version, target_os, target_arch)}.tar.gz"


def expected_pam_members(version: str, target_os: str, target_arch: str) -> list[str]:
    stem = pam_archive_stem(version, target_os, target_arch)
    names = [PAM_MODULE_RELPATH, *NOTICE_FILES]
    return sorted(f"{stem}/{name}" for name in names)


def release_archive_names(version: str) -> list[str]:
    names = [
        name(version, target_os, target_arch)
        for name in (archive_name, sdk_archive_name)
        for target_os, target_arch in RELEASE_TARGETS
    ]
    names.extend(
        pam_archive_name(version, target_os, target_arch)
        for target_os, target_arch in LINUX_PAM_TARGETS
    )
    return sorted(names)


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


def _write_deterministic_archive(
    archive_path: Path, files: list[tuple[str, Path, int]], target_os: str
) -> None:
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


def _finalize_staged_archive(
    repo_root: Path,
    stem: str,
    payload_entries: list[tuple[str, Path, int]],
    archive_path: Path,
    target_os: str,
    out_dir: Path,
    *,
    write_checksums: bool,
) -> tuple[Path, Path]:
    files = list(payload_entries)
    for notice in NOTICE_FILES:
        notice_path = repo_root / notice
        if not notice_path.is_file() or notice_path.stat().st_size == 0:
            raise ValueError(f"Required notice file missing or empty: {notice_path}")
        files.append((f"{stem}/{notice}", notice_path, 0o644))
    files.sort(key=lambda item: item[0])

    out_dir.mkdir(parents=True, exist_ok=True)
    _write_deterministic_archive(archive_path, files, target_os)

    checksums_path = out_dir / "checksums.txt"
    if write_checksums:
        digest = sha256_file(archive_path)
        checksums_path.write_bytes(f"{digest}  {archive_path.name}\n".encode())
    return archive_path, checksums_path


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

    stem = archive_stem(version, target_os, target_arch)
    return _finalize_staged_archive(
        repo_root,
        stem,
        [(f"{stem}/{expected_bin}", binary_path, 0o755)],
        out_dir / archive_name(version, target_os, target_arch),
        target_os,
        out_dir,
        write_checksums=write_checksums,
    )


def check_sdk_header(header: Path) -> None:
    actual_sha = sha256_file(header)
    if actual_sha != SDK_HEADER_SHA256:
        raise ValueError(
            f"C ABI header does not match the frozen 1.0 header: "
            f"expected {SDK_HEADER_SHA256}, got {actual_sha} ({header})"
        )


def stage_sdk_archive(
    repo_root: Path,
    library_path: Path,
    target_os: str,
    target_arch: str,
    out_dir: Path,
    expected_version: str | None = None,
    *,
    write_checksums: bool = True,
) -> tuple[Path, Path]:
    version = resolve_release_version(repo_root, expected_version)
    _validate_regular_file(library_path, "SDK shared library")
    expected_lib = library_name(target_os)
    if library_path.name != expected_lib:
        raise ValueError(f"Expected SDK library named {expected_lib}, got {library_path.name}")
    header_path = repo_root / SDK_HEADER_RELPATH
    _validate_regular_file(header_path, "C ABI header")
    check_sdk_header(header_path)

    stem = sdk_archive_stem(version, target_os, target_arch)
    return _finalize_staged_archive(
        repo_root,
        stem,
        [
            (f"{stem}/{expected_lib}", library_path, 0o755),
            (f"{stem}/{SDK_HEADER_RELPATH}", header_path, 0o644),
        ],
        out_dir / sdk_archive_name(version, target_os, target_arch),
        target_os,
        out_dir,
        write_checksums=write_checksums,
    )


def stage_pam_archive(
    repo_root: Path,
    pam_path: Path,
    target_os: str,
    target_arch: str,
    out_dir: Path,
    expected_version: str | None = None,
    *,
    write_checksums: bool = True,
) -> tuple[Path, Path]:
    version = resolve_release_version(repo_root, expected_version)
    stem = pam_archive_stem(version, target_os, target_arch)
    _validate_regular_file(pam_path, "Linux PAM module")
    if pam_path.name != PAM_MODULE_NAME:
        raise ValueError(f"Expected Linux PAM module named {PAM_MODULE_NAME}, got {pam_path.name}")

    return _finalize_staged_archive(
        repo_root,
        stem,
        [(f"{stem}/{PAM_MODULE_RELPATH}", pam_path, 0o755)],
        out_dir / pam_archive_name(version, target_os, target_arch),
        target_os,
        out_dir,
        write_checksums=write_checksums,
    )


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


def _parse_pe_headers(data: bytes) -> tuple[int, int, int, int, int, int]:
    """Parse common COFF and PE32/PE32+ optional header fields."""
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise ValueError("Invalid Windows PE header (missing MZ signature)")
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 24 > len(data) or data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        raise ValueError("Invalid Windows PE signature")
    coff = e_lfanew + 4
    machine, num_sections, _, _, _, opt_size, characteristics = struct.unpack_from(
        "<HHIIIHH", data, coff
    )
    opt = coff + 20
    if opt + opt_size > len(data) or opt_size < 112:
        raise ValueError("Truncated Windows PE optional header")
    magic = struct.unpack_from("<H", data, opt)[0]
    if magic not in (0x10B, 0x20B):
        raise ValueError(f"Unsupported Windows PE optional header magic: 0x{magic:x}")
    return machine, characteristics, magic, opt, opt_size, num_sections


def parse_pe_header_info(data: bytes) -> tuple[int, int, int]:
    """Return (machine, characteristics, optional_magic) from a PE32/PE32+ image."""
    machine, characteristics, magic, _, _, _ = _parse_pe_headers(data)
    return machine, characteristics, magic


def parse_pe_imports(data: bytes) -> list[str]:
    """Return imported DLL names from a PE32/PE32+ binary."""
    _, _, magic, opt, opt_size, num_sections = _parse_pe_headers(data)
    if magic == 0x20B:  # PE32+
        dd_count_off, dd_off = opt + 108, opt + 112
    else:  # PE32
        dd_count_off, dd_off = opt + 92, opt + 96
    num_rva = struct.unpack_from("<I", data, dd_count_off)[0]
    if num_rva < 2 or dd_off + 16 > opt + opt_size:
        raise ValueError("Windows PE binary has no import data directory")
    import_rva, import_size = struct.unpack_from("<II", data, dd_off + 8)
    if import_rva == 0 or import_size == 0:
        raise ValueError("Windows PE import directory is empty")
    if num_rva > 13 and dd_off + 14 * 8 <= opt + opt_size:
        delay_rva, delay_size = struct.unpack_from("<II", data, dd_off + 13 * 8)
        if delay_rva != 0 or delay_size != 0:
            raise ValueError(
                "Disallowed non-empty Windows PE delay-load import directory "
                f"(rva=0x{delay_rva:x}, size=0x{delay_size:x})"
            )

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


def check_windows_dll_import_policy(imports: list[str]) -> list[str]:
    check_pe_import_policy(imports)
    for dll in imports:
        lower = dll.lower()
        if any(token in lower for token in DISALLOWED_WINDOWS_DLL_IMPORT_SUBSTRINGS):
            raise ValueError(f"Forbidden PC/SC or PAM DLL import in {WINDOWS_DLL_NAME}: {dll}")
        if lower not in ALLOWED_WINDOWS_DLL_SYSTEM_IMPORTS:
            raise ValueError(f"Non-system DLL import in release {WINDOWS_DLL_NAME}: {dll}")
    return imports


def check_windows_dll_pe(dll_path: Path) -> list[str]:
    _validate_regular_file(dll_path, "Windows DLL")
    if dll_path.name != WINDOWS_DLL_NAME:
        raise ValueError(f"Expected Windows DLL named {WINDOWS_DLL_NAME}, got {dll_path.name}")
    data = dll_path.read_bytes()
    machine, characteristics, magic = parse_pe_header_info(data)
    if machine != IMAGE_FILE_MACHINE_AMD64 or magic != 0x20B:
        raise ValueError(
            f"Expected PE32+ x64 image for {WINDOWS_DLL_NAME}, "
            f"got machine=0x{machine:x}, magic=0x{magic:x}"
        )
    if (characteristics & IMAGE_FILE_DLL) == 0:
        raise ValueError(f"Windows binary is not a PE DLL (missing IMAGE_FILE_DLL): {dll_path}")
    return check_windows_dll_import_policy(parse_pe_imports(data))


def parse_cmake_cache(cache_path: Path) -> dict[str, str]:
    _validate_regular_file(cache_path, "CMake cache")
    entries: dict[str, str] = {}
    for raw in cache_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("//") or "=" not in line:
            continue
        key_part, value = line.split("=", maxsplit=1)
        key = key_part.split(":", maxsplit=1)[0].strip()
        if key:
            entries[key] = value.strip()
    return entries


def _select_release_cmake_library(value: str) -> str:
    parts = [part.strip() for part in value.split(";") if part.strip()]
    for idx, part in enumerate(parts):
        if part.lower() == "optimized" and idx + 1 < len(parts):
            return parts[idx + 1]
    return parts[0] if parts else ""


def _validate_static_mt_openssl_lib(value: str, label: str) -> str:
    lib_path = _select_release_cmake_library(value)
    if not lib_path or "notfound" in lib_path.lower():
        raise ValueError(f"Missing static Release OpenSSL library for {label}: {value!r}")
    if not lib_path.lower().endswith(".lib"):
        raise ValueError(f"Expected static .lib archive for {label}, got {lib_path!r}")
    components = {part.lower() for part in re.split(r"[\\/]+", lib_path) if part}
    if components & {"md", "mdd", "mtd"}:
        raise ValueError(
            f"OpenSSL library for {label} uses non-/MT runtime directory: {lib_path!r}"
        )
    return lib_path


def verify_windows_static_mt_cmake_cache(build_dir: Path) -> dict[str, str]:
    entries = parse_cmake_cache(build_dir / "CMakeCache.txt")
    runtime = entries.get("CMAKE_MSVC_RUNTIME_LIBRARY", "")
    if runtime != "MultiThreaded":
        raise ValueError(
            f"Expected CMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded (/MT), got {runtime!r}"
        )
    if entries.get("OPENSSL_USE_STATIC_LIBS", "").lower() not in CMAKE_TRUTHY_VALUES:
        raise ValueError(
            f"Expected OPENSSL_USE_STATIC_LIBS=ON, got {entries.get('OPENSSL_USE_STATIC_LIBS')!r}"
        )
    if entries.get("OPENSSL_MSVC_STATIC_RT", "").lower() not in CMAKE_TRUTHY_VALUES:
        raise ValueError(
            f"Expected OPENSSL_MSVC_STATIC_RT=ON, got {entries.get('OPENSSL_MSVC_STATIC_RT')!r}"
        )
    crypto_raw = entries.get("LIB_EAY_RELEASE") or entries.get("OPENSSL_CRYPTO_LIBRARY") or ""
    ssl_raw = entries.get("SSL_EAY_RELEASE") or entries.get("OPENSSL_SSL_LIBRARY") or ""
    crypto_lib = _validate_static_mt_openssl_lib(crypto_raw, "OpenSSL Crypto")
    ssl_lib = _validate_static_mt_openssl_lib(ssl_raw, "OpenSSL SSL")
    return {"runtime": runtime, "crypto_lib": crypto_lib, "ssl_lib": ssl_lib}


def find_msvc_tool_dir(build_dir: Path) -> Path:
    cmake_files = build_dir / "CMakeFiles"
    if not cmake_files.is_dir():
        raise ValueError(f"CMakeFiles directory not found in build directory: {build_dir}")
    compiler_files = sorted(cmake_files.glob("*/CMakeCXXCompiler.cmake"))
    if not compiler_files:
        raise ValueError(f"CMakeCXXCompiler.cmake not found under {cmake_files}")
    for compiler_file in compiler_files:
        _validate_regular_file(compiler_file, "CMake C++ compiler metadata")
        for line in compiler_file.read_text(encoding="utf-8").splitlines():
            match = CMAKE_CXX_COMPILER_PATTERN.match(line.strip())
            if not match:
                continue
            tool_dir = Path(match.group(1)).parent
            for candidate_name in ("dumpbin.exe", "dumpbin"):
                candidate = tool_dir / candidate_name
                if candidate.exists():
                    _validate_regular_file(candidate, "MSVC dumpbin tool")
                    return tool_dir
            raise ValueError(f"MSVC dumpbin.exe not found in compiler directory: {tool_dir}")
    raise ValueError(f"CMAKE_CXX_COMPILER entry not found in {compiler_files[0]}")


def verify_windows_dll(
    repo_root: Path,
    build_dir: Path,
    dll_path: Path,
    expected_version: str | None = None,
) -> tuple[list[str], Path]:
    resolve_release_version(repo_root, expected_version)
    _validate_regular_file(repo_root / SDK_HEADER_RELPATH, "C ABI header")
    verify_windows_static_mt_cmake_cache(build_dir)
    for name in WINDOWS_HOOK_INPUTS:
        _validate_regular_file(build_dir / name, "Windows linker input")
        check_no_test_hooks(build_dir / name)
    imports = check_windows_dll_pe(dll_path)
    tool_dir = find_msvc_tool_dir(build_dir)
    return imports, tool_dir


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


def check_linux_sdk_ldd_output(output: str) -> list[str]:
    libs = check_linux_ldd_output(output)
    for line in libs:
        lower = line.lower()
        if any(token in lower for token in DISALLOWED_SDK_LIBRARY_SUBSTRINGS):
            raise ValueError(f"Disallowed Linux SDK shared library dependency: {line}")
    return libs


def _parse_version_tuple(raw: str) -> tuple[int, ...]:
    return tuple(int(part) for part in raw.split("."))


def _is_permitted_linux_lib_path(path_text: str) -> bool:
    if not path_text.startswith(ALLOWED_LINUX_LIB_DIR_PREFIXES):
        return False
    return ".." not in Path(path_text).parts


def check_linux_pam_ldd_output(output: str) -> list[str]:
    libs = [line.strip() for line in output.splitlines() if line.strip()]
    seen_sonames: set[str] = set()
    for line in libs:
        if "not found" in line:
            raise ValueError(f"Unresolved Linux PAM shared library dependency: {line}")
        if "=>" in line:
            lhs, rhs = line.split("=>", maxsplit=1)
            soname = lhs.strip().split(" ", maxsplit=1)[0]
            seen_sonames.add(Path(soname).name)
            resolved = rhs.strip().split(" ", maxsplit=1)[0]
            if not resolved or not _is_permitted_linux_lib_path(resolved):
                raise ValueError(f"Unexpected Linux PAM library path: {line}")
        else:
            token = line.split(" ", maxsplit=1)[0]
            seen_sonames.add(Path(token).name)
            if token not in ALLOWED_LINUX_VDSO_NAMES and not _is_permitted_linux_lib_path(token):
                raise ValueError(f"Unexpected standalone Linux PAM library path: {line}")
    missing = sorted(REQUIRED_LINUX_PAM_SONAMES - seen_sonames)
    if missing:
        raise ValueError(f"Linux PAM module missing required shared libraries: {missing}")
    return libs


def check_linux_pam_readelf_dynamic(output: str) -> list[str]:
    needed: list[str] = []
    saw_now = False
    saw_nodelete = False
    for raw in output.splitlines():
        line = raw.strip()
        if "(RPATH)" in line or "(RUNPATH)" in line:
            raise ValueError(f"Linux PAM module unexpectedly contains RPATH/RUNPATH: {line}")
        match = NEEDED_TAG_PATTERN.search(line)
        if match:
            soname = match.group(1).strip()
            if soname not in ALLOWED_LINUX_PAM_NEEDED:
                raise ValueError(f"Disallowed DT_NEEDED entry in Linux PAM module: {soname}")
            needed.append(soname)
        if ("(FLAGS)" in line or "(FLAGS_1)" in line) and re.search(r"\b(?:BIND_)?NOW\b", line):
            saw_now = True
        if "(FLAGS_1)" in line and re.search(r"\bNODELETE\b", line):
            saw_nodelete = True
    missing = sorted(REQUIRED_LINUX_PAM_SONAMES - set(needed))
    if missing:
        raise ValueError(f"Linux PAM module DT_NEEDED missing required libraries: {missing}")
    if not saw_now:
        raise ValueError("Linux PAM module is missing BIND_NOW / NOW dynamic relocation flag")
    if not saw_nodelete:
        raise ValueError("Linux PAM module is missing DF_1_NODELETE dynamic flag")
    return needed


def check_linux_pam_program_headers(output: str) -> None:
    if not any(GNU_RELRO_PHDR_PATTERN.match(line) for line in output.splitlines()):
        raise ValueError("Linux PAM module is missing PT_GNU_RELRO program header (Full RELRO)")


def check_linux_pam_exports_output(output: str) -> list[str]:
    exports: list[str] = []
    for raw in output.splitlines():
        line = raw.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 2 or parts[1] != "T":
            raise ValueError(
                f"Expected defined global function symbol (type T) in Linux PAM module, got: {line!r}"
            )
        exports.append(parts[0])
    exports.sort()
    if exports != list(EXPECTED_PAM_EXPORTS):
        raise ValueError(
            f"Unexpected dynamic exports in Linux PAM module: {exports} "
            f"(expected {list(EXPECTED_PAM_EXPORTS)})"
        )
    return exports


def check_linux_pam_version_needs(output: str) -> None:
    saw_libpam = False
    saw_glibc = False
    saw_openssl = False
    for match in VERSION_NEED_NAME_PATTERN.finditer(output):
        prefix, ver_text = match.group(1), match.group(2)
        ver = _parse_version_tuple(ver_text)
        if prefix == "GLIBC":
            saw_glibc = True
            if ver > MAX_LINUX_PAM_GLIBC:
                raise ValueError(
                    f"Linux PAM module requires GLIBC_{ver_text} above Ubuntu 24.04 baseline "
                    f"GLIBC_{'.'.join(map(str, MAX_LINUX_PAM_GLIBC))}"
                )
        elif prefix == "GLIBCXX":
            if ver > MAX_LINUX_PAM_GLIBCXX:
                raise ValueError(
                    f"Linux PAM module requires GLIBCXX_{ver_text} above Ubuntu 24.04 baseline "
                    f"GLIBCXX_{'.'.join(map(str, MAX_LINUX_PAM_GLIBCXX))}"
                )
        elif prefix == "OPENSSL":
            saw_openssl = True
            if len(ver) < 2 or ver[:2] != (3, 0) or ver > MAX_LINUX_PAM_OPENSSL:
                raise ValueError(
                    f"Linux PAM module requires OPENSSL_{ver_text} outside OpenSSL 3.0 ABI baseline"
                )
        elif prefix in {"LIBPAM", "LIBPAM_EXTENSION"}:
            if prefix == "LIBPAM" and ver == (1, 0):
                saw_libpam = True
            elif ver > (1, 0):
                raise ValueError(f"Unexpected Linux-PAM symbol version {prefix}_{ver_text}")
    if not (saw_libpam and saw_glibc and saw_openssl):
        raise ValueError(
            "Linux PAM module version-needs table missing expected LIBPAM_1.0, GLIBC, or OPENSSL_3.0 entries"
        )


def check_pam_elf_and_links(pam_module: Path, target_arch: str | None = None) -> list[str]:
    clean_env = sanitized_env("linux")
    if target_arch is not None:
        if target_arch not in {"amd64", "arm64"}:
            raise ValueError(f"Unsupported Linux PAM architecture: {target_arch!r}")
        expected_machine = "AArch64" if target_arch == "arm64" else "X86-64"
        hdr = subprocess.run(
            ["readelf", "-h", str(pam_module)],
            check=True,
            capture_output=True,
            text=True,
            env=clean_env,
        )
        if expected_machine not in hdr.stdout:
            raise ValueError(
                f"Expected ELF machine {expected_machine} in {pam_module}, got:\n{hdr.stdout}"
            )
    phdr = subprocess.run(
        ["readelf", "-lW", str(pam_module)],
        check=True,
        capture_output=True,
        text=True,
        env=clean_env,
    )
    check_linux_pam_program_headers(phdr.stdout)
    dyn = subprocess.run(
        ["readelf", "-d", str(pam_module)],
        check=True,
        capture_output=True,
        text=True,
        env=clean_env,
    )
    check_linux_pam_readelf_dynamic(dyn.stdout)
    ver = subprocess.run(
        ["readelf", "-V", str(pam_module)],
        check=True,
        capture_output=True,
        text=True,
        env=clean_env,
    )
    check_linux_pam_version_needs(ver.stdout)
    nm_res = subprocess.run(
        ["nm", "-D", "--defined-only", "--format=posix", str(pam_module)],
        check=True,
        capture_output=True,
        text=True,
        env=clean_env,
    )
    check_linux_pam_exports_output(nm_res.stdout)
    ldd_res = subprocess.run(
        ["ldd", str(pam_module)],
        check=True,
        capture_output=True,
        text=True,
        env=clean_env,
    )
    return check_linux_pam_ldd_output(ldd_res.stdout)


def check_macos_sdk_otool_output(
    output: str, expected_install_name: str = MACOS_SDK_INSTALL_NAME
) -> list[str]:
    lines = output.splitlines()
    if len(lines) < 3:
        raise ValueError(f"Unexpected otool -L output for macOS SDK library: {output!r}")
    saw_self = False
    libs: list[str] = []
    for line in lines[1:]:
        dep = line.strip().split(" (", maxsplit=1)[0]
        if not dep:
            continue
        if not saw_self and dep == expected_install_name:
            saw_self = True
            continue
        lower = dep.lower()
        if any(token in lower for token in DISALLOWED_SDK_LIBRARY_SUBSTRINGS):
            raise ValueError(f"Disallowed macOS SDK library dependency: {dep}")
        if not (dep.startswith("/System/Library/") or dep.startswith("/usr/lib/")):
            raise ValueError(f"Disallowed non-system macOS SDK library dependency: {dep}")
        libs.append(dep)
    if not saw_self:
        raise ValueError(
            f"macOS SDK library did not report expected install_name {expected_install_name!r}"
        )
    if not libs:
        raise ValueError("macOS SDK library listed zero system dependencies")
    return libs


def check_no_test_hooks(path: Path) -> None:
    if TEST_HOOK_MARKER in path.read_bytes():
        raise ValueError(
            f"{path.name} contains test-hook marker: {TEST_HOOK_MARKER.decode('ascii')}"
        )


def check_sdk_dynamic_links(library: Path, target_os: str) -> list[str]:
    if target_os == "darwin":
        result = subprocess.run(
            ["otool", "-L", str(library)],
            check=True,
            capture_output=True,
            text=True,
        )
        return check_macos_sdk_otool_output(result.stdout)

    if target_os == "linux":
        result = subprocess.run(
            ["ldd", str(library)],
            check=True,
            capture_output=True,
            text=True,
        )
        return check_linux_sdk_ldd_output(result.stdout)

    if target_os == "windows":
        return check_windows_dll_pe(library)

    return []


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


def load_extracted_library(library: Path, target_os: str) -> None:
    """Load the library in a child process and call its ABI version entry point."""
    probe = (
        "import ctypes, sys\n"
        "version = ctypes.CDLL(sys.argv[1]).pyloros_abi_version\n"
        "version.argtypes, version.restype = [], ctypes.c_uint32\n"
        "print(version())\n"
    )
    result = subprocess.run(
        [sys.executable, "-I", "-c", probe, str(library.resolve())],
        capture_output=True,
        text=True,
        timeout=30,
        env=sanitized_env(target_os),
    )
    if result.returncode != 0 or result.stdout.strip() != str(SDK_ABI_VERSION):
        raise ValueError(
            f"Extracted SDK library failed to load or reported the wrong ABI "
            f"(rc={result.returncode}): stdout={result.stdout!r} stderr={result.stderr!r}"
        )


def load_extracted_pam_module(pam_module: Path) -> None:
    """Load pam_pyloros.so with RTLD_NOW in an isolated child process and verify PAM entry points."""
    probe = (
        "import ctypes, os, sys\n"
        "mod = ctypes.CDLL(sys.argv[1], mode=os.RTLD_NOW)\n"
        "assert mod.pam_sm_authenticate and mod.pam_sm_setcred\n"
        "print('pam_ok')\n"
    )
    result = subprocess.run(
        [sys.executable, "-I", "-c", probe, str(pam_module.resolve())],
        capture_output=True,
        text=True,
        timeout=30,
        env=sanitized_env("linux"),
    )
    if result.returncode != 0 or result.stdout.strip() != "pam_ok":
        raise ValueError(
            f"Extracted Linux PAM module failed RTLD_NOW load or missing entry points "
            f"(rc={result.returncode}): stdout={result.stdout!r} stderr={result.stderr!r}"
        )


def _verify_archive_manifest(archive: Path, checksums: Path, expected_name: str, label: str) -> None:
    if archive.name != expected_name:
        raise ValueError(f"Expected {label} named {expected_name}, got {archive.name}")
    manifest = parse_checksums(checksums)
    if archive.name not in manifest:
        raise ValueError(f"{archive.name} missing from {checksums}")
    actual_sha = sha256_file(archive)
    if actual_sha != manifest[archive.name]:
        raise ValueError(
            f"Checksum mismatch for {archive.name}: expected {manifest[archive.name]}, got {actual_sha}"
        )


def _verify_extracted_common(
    root_dir: Path,
    payload_name: str,
    target_os: str,
    target_arch: str,
    archive_label: str,
    payload_label: str,
    expected_sha256: str | None,
) -> tuple[Path, str]:
    for notice in NOTICE_FILES:
        notice_file = root_dir / notice
        if not notice_file.is_file() or notice_file.stat().st_size == 0:
            raise ValueError(f"Extracted notice file missing or empty: {notice_file}")
    extracted = root_dir / payload_name
    if not extracted.is_file():
        raise ValueError(f"Extracted {payload_label} missing: {extracted}")
    if target_os != "windows" and not os.access(extracted, os.X_OK):
        raise ValueError(f"Extracted {payload_label} is not executable: {extracted}")

    actual_sha = sha256_file(extracted)
    if expected_sha256 is not None:
        want_sha = _validate_sha256(expected_sha256, f"{target_os}_{target_arch} {payload_label}")
        if actual_sha != want_sha:
            raise ValueError(
                f"Embedded {payload_label} SHA-256 mismatch in {archive_label}: "
                f"expected {want_sha}, got {actual_sha}"
            )
    return extracted, actual_sha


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
    _verify_archive_manifest(
        archive, checksums, archive_name(version, target_os, target_arch), "archive"
    )

    expected = expected_members(version, target_os, target_arch)
    with tempfile.TemporaryDirectory(prefix="pyloros-verify-") as tmp:
        dest = Path(tmp)
        _extract_verified(archive, expected, target_os, dest)
        stem = archive_stem(version, target_os, target_arch)
        extracted_bin, actual_bin_sha = _verify_extracted_common(
            dest / stem,
            binary_name(target_os),
            target_os,
            target_arch,
            archive.name,
            "binary",
            expected_binary_sha256,
        )
        check_no_test_hooks(extracted_bin)

        if check_links:
            libs = check_dynamic_links(extracted_bin, target_os)
            for lib in libs:
                print(f"linked: {lib}")
        if run_binary:
            run_extracted_binary(extracted_bin, target_os, expected_version=version)
        if extract_binary_to is not None:
            _copy_payload(extracted_bin, extract_binary_to, target_os)
        return actual_bin_sha


def verify_sdk_archive(
    archive: Path,
    checksums: Path,
    version: str,
    target_os: str,
    target_arch: str,
    *,
    expected_library_sha256: str | None = None,
    expected_header_path: Path | None = None,
    extract_library_to: Path | None = None,
    check_links: bool = False,
    load_library: bool = False,
) -> str:
    _verify_archive_manifest(
        archive, checksums, sdk_archive_name(version, target_os, target_arch), "SDK archive"
    )

    expected = expected_sdk_members(version, target_os, target_arch)
    with tempfile.TemporaryDirectory(prefix="pyloros-sdk-verify-") as tmp:
        dest = Path(tmp)
        _extract_verified(archive, expected, target_os, dest)
        stem = sdk_archive_stem(version, target_os, target_arch)
        root_dir = dest / stem
        extracted_header = root_dir / SDK_HEADER_RELPATH
        check_sdk_header(extracted_header)
        if expected_header_path is not None:
            _validate_regular_file(expected_header_path, "Expected C ABI header")
            if extracted_header.read_bytes() != expected_header_path.read_bytes():
                raise ValueError(
                    f"Extracted C ABI header mismatch against {expected_header_path}"
                )
        extracted_lib, actual_lib_sha = _verify_extracted_common(
            root_dir,
            library_name(target_os),
            target_os,
            target_arch,
            archive.name,
            "SDK library",
            expected_library_sha256,
        )
        check_no_test_hooks(extracted_lib)
        if check_links:
            for lib in check_sdk_dynamic_links(extracted_lib, target_os):
                print(f"sdk-linked: {lib}")
        if load_library:
            load_extracted_library(extracted_lib, target_os)
        if extract_library_to is not None:
            _copy_payload(extracted_lib, extract_library_to, target_os)
        return actual_lib_sha


def verify_pam_archive(
    archive: Path,
    checksums: Path,
    version: str,
    target_os: str,
    target_arch: str,
    *,
    expected_pam_sha256: str | None = None,
    extract_pam_to: Path | None = None,
    check_links: bool = False,
    load_pam: bool = False,
) -> str:
    _verify_archive_manifest(
        archive, checksums, pam_archive_name(version, target_os, target_arch), "Linux PAM archive"
    )

    expected = expected_pam_members(version, target_os, target_arch)
    with tempfile.TemporaryDirectory(prefix="pyloros-pam-verify-") as tmp:
        dest = Path(tmp)
        _extract_verified(archive, expected, target_os, dest)
        stem = pam_archive_stem(version, target_os, target_arch)
        extracted_pam, actual_pam_sha = _verify_extracted_common(
            dest / stem,
            PAM_MODULE_RELPATH,
            target_os,
            target_arch,
            archive.name,
            "Linux PAM module",
            expected_pam_sha256,
        )
        check_no_test_hooks(extracted_pam)
        if check_links:
            for lib in check_pam_elf_and_links(extracted_pam, target_arch):
                print(f"pam-linked: {lib}")
        if load_pam:
            load_extracted_pam_module(extracted_pam)
        if extract_pam_to is not None:
            _copy_payload(extracted_pam, extract_pam_to, target_os)
        return actual_pam_sha


def _copy_payload(payload: Path, out_dir: Path, target_os: str) -> None:
    out_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
    out_path = out_dir / payload.name
    out_path.write_bytes(payload.read_bytes())
    if target_os != "windows":
        os.chmod(out_path, 0o755)


def _verify_transit_digests(
    files: dict[tuple[str, str], Path],
    expected_sha256: dict[tuple[str, str], str],
    label: str,
    required_targets: tuple[tuple[str, str], ...] = RELEASE_TARGETS,
) -> None:
    required = set(required_targets)
    if set(files.keys()) != required or set(expected_sha256.keys()) != required:
        raise ValueError(f"Release bundle requires a {label} for exact targets {sorted(required)}")
    for target in required_targets:
        name = f"{target[0]}_{target[1]} {label}"
        _validate_regular_file(files[target], name)
        want_sha = _validate_sha256(expected_sha256[target], name)
        actual_sha = sha256_file(files[target])
        if actual_sha != want_sha:
            raise ValueError(
                f"Transit digest mismatch for {name}: expected {want_sha}, got {actual_sha}"
            )


def bundle_release(
    repo_root: Path,
    version: str,
    binaries: dict[tuple[str, str], Path],
    expected_binary_sha256: dict[tuple[str, str], str],
    libraries: dict[tuple[str, str], Path],
    expected_library_sha256: dict[tuple[str, str], str],
    pam_modules: dict[tuple[str, str], Path],
    expected_pam_sha256: dict[tuple[str, str], str],
    out_dir: Path,
) -> tuple[Path, str]:
    resolved_version = resolve_release_version(repo_root, version)
    _verify_transit_digests(binaries, expected_binary_sha256, "binary")
    _verify_transit_digests(libraries, expected_library_sha256, "SDK library")
    _verify_transit_digests(
        pam_modules, expected_pam_sha256, "Linux PAM module", required_targets=LINUX_PAM_TARGETS
    )

    out_dir.mkdir(parents=True, exist_ok=True)
    archives: list[Path] = []
    for target_os, target_arch in RELEASE_TARGETS:
        for stage, payload in (
            (stage_archive, binaries[(target_os, target_arch)]),
            (stage_sdk_archive, libraries[(target_os, target_arch)]),
        ):
            archive_path, _ = stage(
                repo_root,
                payload,
                target_os,
                target_arch,
                out_dir,
                resolved_version,
                write_checksums=False,
            )
            archives.append(archive_path)
    for target_os, target_arch in LINUX_PAM_TARGETS:
        pam_archive_path, _ = stage_pam_archive(
            repo_root,
            pam_modules[(target_os, target_arch)],
            target_os,
            target_arch,
            out_dir,
            resolved_version,
            write_checksums=False,
        )
        archives.append(pam_archive_path)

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
    expected_library_sha256: dict[tuple[str, str], str],
    expected_pam_sha256: dict[tuple[str, str], str],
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
    if set(expected_library_sha256.keys()) != set(RELEASE_TARGETS):
        raise ValueError(
            f"Expected SDK library SHA-256 digests for all targets {sorted(RELEASE_TARGETS)}"
        )
    if set(expected_pam_sha256.keys()) != set(LINUX_PAM_TARGETS):
        raise ValueError(
            f"Expected Linux PAM SHA-256 digests for all targets {sorted(LINUX_PAM_TARGETS)}"
        )

    expected_archives = release_archive_names(version)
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
        verify_sdk_archive(
            bundle_dir / sdk_archive_name(version, target_os, target_arch),
            checksums_path,
            version,
            target_os,
            target_arch,
            expected_library_sha256=expected_library_sha256[target],
            extract_library_to=extract_out if is_extract_target else None,
            check_links=check_links and is_extract_target,
            load_library=run_binary and is_extract_target,
        )
    for target_os, target_arch in LINUX_PAM_TARGETS:
        target = (target_os, target_arch)
        is_extract_target = extract_target == target
        verify_pam_archive(
            bundle_dir / pam_archive_name(version, target_os, target_arch),
            checksums_path,
            version,
            target_os,
            target_arch,
            expected_pam_sha256=expected_pam_sha256[target],
            extract_pam_to=extract_out if is_extract_target else None,
            check_links=check_links and is_extract_target,
            load_pam=run_binary and is_extract_target,
        )
    return actual_manifest_sha


def _parse_target(text: str) -> tuple[str, str]:
    parts = text.split("_", maxsplit=1)
    if len(parts) != 2 or (parts[0], parts[1]) not in RELEASE_TARGETS:
        raise ValueError(f"Unsupported release target: {text!r}")
    return parts[0], parts[1]


def _add_target_arguments(parser: argparse.ArgumentParser, *, with_paths: bool) -> None:
    for target_os, target_arch in RELEASE_TARGETS:
        for kind in ("binary", "library"):
            if with_paths:
                parser.add_argument(f"--{target_os}-{target_arch}-{kind}", type=Path, required=True)
            # The CLI digest keeps its original short name.
            infix = "" if kind == "binary" else "library-"
            parser.add_argument(f"--{target_os}-{target_arch}-{infix}sha256", required=True)
    for target_os, target_arch in LINUX_PAM_TARGETS:
        if with_paths:
            parser.add_argument(f"--{target_os}-{target_arch}-pam", type=Path, required=True)
        parser.add_argument(f"--{target_os}-{target_arch}-pam-sha256", required=True)


def _target_values(
    args: argparse.Namespace,
    suffix: str,
    targets: tuple[tuple[str, str], ...] = RELEASE_TARGETS,
) -> dict[tuple[str, str], object]:
    return {
        (target_os, target_arch): getattr(args, f"{target_os}_{target_arch}_{suffix}")
        for target_os, target_arch in targets
    }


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

    stage_sdk_p = subparsers.add_parser(
        "stage-sdk", help="Create a staged libpyloros SDK archive and checksums.txt"
    )
    stage_sdk_p.add_argument("--repo", type=Path, default=Path.cwd())
    stage_sdk_p.add_argument("--library", type=Path, required=True)
    stage_sdk_p.add_argument("--os", dest="target_os", choices=VALID_OS, required=True)
    stage_sdk_p.add_argument("--arch", dest="target_arch", choices=VALID_ARCH, required=True)
    stage_sdk_p.add_argument("--out-dir", type=Path, required=True)
    stage_sdk_p.add_argument("--expected-version", default=None)

    verify_sdk_p = subparsers.add_parser(
        "verify-sdk", help="Verify staged libpyloros SDK archive hash, contents, and link policy"
    )
    verify_sdk_p.add_argument("--repo", type=Path, default=Path.cwd())
    verify_sdk_p.add_argument("--archive", type=Path, required=True)
    verify_sdk_p.add_argument("--checksums", type=Path, required=True)
    verify_sdk_p.add_argument("--os", dest="target_os", choices=VALID_OS, required=True)
    verify_sdk_p.add_argument("--arch", dest="target_arch", choices=VALID_ARCH, required=True)
    verify_sdk_p.add_argument("--expected-version", default=None)
    verify_sdk_p.add_argument("--expected-library-sha256", default=None)
    verify_sdk_p.add_argument("--check-links", action="store_true")
    verify_sdk_p.add_argument("--load-library", action="store_true")

    stage_pam_p = subparsers.add_parser(
        "stage-pam", help="Create a staged Linux pam_pyloros.so archive and checksums.txt"
    )
    stage_pam_p.add_argument("--repo", type=Path, default=Path.cwd())
    stage_pam_p.add_argument("--pam", type=Path, required=True)
    stage_pam_p.add_argument("--os", dest="target_os", choices=("linux",), required=True)
    stage_pam_p.add_argument("--arch", dest="target_arch", choices=VALID_ARCH, required=True)
    stage_pam_p.add_argument("--out-dir", type=Path, required=True)
    stage_pam_p.add_argument("--expected-version", default=None)

    verify_pam_p = subparsers.add_parser(
        "verify-pam",
        help="Verify staged Linux pam_pyloros.so archive hash, contents, ELF metadata and RTLD_NOW load",
    )
    verify_pam_p.add_argument("--repo", type=Path, default=Path.cwd())
    verify_pam_p.add_argument("--archive", type=Path, required=True)
    verify_pam_p.add_argument("--checksums", type=Path, required=True)
    verify_pam_p.add_argument("--os", dest="target_os", choices=("linux",), required=True)
    verify_pam_p.add_argument("--arch", dest="target_arch", choices=VALID_ARCH, required=True)
    verify_pam_p.add_argument("--expected-version", default=None)
    verify_pam_p.add_argument("--expected-pam-sha256", default=None)
    verify_pam_p.add_argument("--check-links", action="store_true")
    verify_pam_p.add_argument("--load-pam", action="store_true")

    pam_mod_p = subparsers.add_parser(
        "verify-pam-module",
        help="Verify ELF dynamic policy, exports, symbol versions, and RTLD_NOW load of a built pam_pyloros.so",
    )
    pam_mod_p.add_argument("--pam", type=Path, required=True)
    pam_mod_p.add_argument("--arch", dest="target_arch", choices=VALID_ARCH, required=True)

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

    dll_p = subparsers.add_parser(
        "verify-windows-dll",
        help="Verify Windows pyloros.dll /MT, static OpenSSL, PE policy, and MSVC dumpbin tool path",
    )
    dll_p.add_argument("--repo", type=Path, default=Path.cwd())
    dll_p.add_argument("--build-dir", type=Path, required=True)
    dll_p.add_argument("--dll", type=Path, required=True)
    dll_p.add_argument("--expected-version", default=None)

    library_p = subparsers.add_parser("verify-library", help="Verify links and ABI of a built SDK library")
    library_p.add_argument("--library", type=Path, required=True)
    library_p.add_argument("--os", dest="target_os", choices=VALID_OS, required=True)

    bundle_p = subparsers.add_parser("bundle", help="Package all release targets and unified checksums.txt")
    bundle_p.add_argument("--repo", type=Path, default=Path.cwd())
    bundle_p.add_argument("--version", required=True)
    bundle_p.add_argument("--out-dir", type=Path, required=True)
    _add_target_arguments(bundle_p, with_paths=True)

    vbundle_p = subparsers.add_parser("verify-bundle", help="Verify full release bundle inventory and hashes")
    vbundle_p.add_argument("--bundle-dir", type=Path, required=True)
    vbundle_p.add_argument("--version", required=True)
    vbundle_p.add_argument("--expected-checksums-sha256", required=True)
    _add_target_arguments(vbundle_p, with_paths=False)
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

    if args.command == "stage-sdk":
        archive, checksums = stage_sdk_archive(
            args.repo,
            args.library,
            args.target_os,
            args.target_arch,
            args.out_dir,
            args.expected_version,
        )
        print(f"Staged SDK {archive.name} ({checksums.name})")
        return 0

    if args.command == "verify-sdk":
        version = resolve_release_version(args.repo, args.expected_version)
        verify_sdk_archive(
            args.archive,
            args.checksums,
            version,
            args.target_os,
            args.target_arch,
            expected_library_sha256=args.expected_library_sha256,
            expected_header_path=args.repo / SDK_HEADER_RELPATH,
            check_links=args.check_links,
            load_library=args.load_library,
        )
        print(f"Verified SDK {args.archive.name}")
        return 0

    if args.command == "stage-pam":
        archive, checksums = stage_pam_archive(
            args.repo,
            args.pam,
            args.target_os,
            args.target_arch,
            args.out_dir,
            args.expected_version,
        )
        print(f"Staged PAM {archive.name} ({checksums.name})")
        return 0

    if args.command == "verify-pam":
        version = resolve_release_version(args.repo, args.expected_version)
        verify_pam_archive(
            args.archive,
            args.checksums,
            version,
            args.target_os,
            args.target_arch,
            expected_pam_sha256=args.expected_pam_sha256,
            check_links=args.check_links,
            load_pam=args.load_pam,
        )
        print(f"Verified PAM {args.archive.name}")
        return 0

    if args.command == "verify-pam-module":
        _validate_regular_file(args.pam, "Linux PAM module")
        if args.pam.name != PAM_MODULE_NAME:
            raise ValueError(
                f"Expected Linux PAM module named {PAM_MODULE_NAME}, got {args.pam.name}"
            )
        check_no_test_hooks(args.pam)
        for lib in check_pam_elf_and_links(args.pam, args.target_arch):
            print(f"pam-linked: {lib}")
        load_extracted_pam_module(args.pam)
        print(f"sha256={sha256_file(args.pam)}")
        return 0

    if args.command == "verify-binary":
        _validate_regular_file(args.binary, "Binary")
        check_no_test_hooks(args.binary)
        for lib in check_dynamic_links(args.binary, args.target_os):
            print(f"linked: {lib}")
        run_extracted_binary(args.binary, args.target_os, expected_version=args.expected_version)
        print(f"sha256={sha256_file(args.binary)}")
        return 0

    if args.command == "verify-library":
        _validate_regular_file(args.library, "SDK shared library")
        check_no_test_hooks(args.library)
        for lib in check_sdk_dynamic_links(args.library, args.target_os):
            print(f"sdk-linked: {lib}")
        load_extracted_library(args.library, args.target_os)
        print(f"sha256={sha256_file(args.library)}")
        return 0

    if args.command == "verify-windows-dll":
        imports, tool_dir = verify_windows_dll(
            args.repo,
            args.build_dir,
            args.dll,
            expected_version=args.expected_version,
        )
        for lib in imports:
            print(f"linked: {lib}")
        print(f"compiler_dir={tool_dir.as_posix()}")
        return 0

    if args.command == "bundle":
        _, manifest_sha = bundle_release(
            args.repo,
            args.version,
            _target_values(args, "binary"),
            _target_values(args, "sha256"),
            _target_values(args, "library"),
            _target_values(args, "library_sha256"),
            _target_values(args, "pam", LINUX_PAM_TARGETS),
            _target_values(args, "pam_sha256", LINUX_PAM_TARGETS),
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
            _target_values(args, "sha256"),
            _target_values(args, "library_sha256"),
            _target_values(args, "pam_sha256", LINUX_PAM_TARGETS),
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
