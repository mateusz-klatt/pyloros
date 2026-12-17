#!/usr/bin/env python3
"""Verify that a client-only binary has zero dynamic PC/SC library dependencies."""

from __future__ import annotations

import argparse
from pathlib import Path
import re
import struct
import subprocess
import sys

FORBIDDEN_SUBSTRINGS = ("pcsclite", "winscard", "pcsc.framework")
IMAGE_DIRECTORY_ENTRY_IMPORT = 1
IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT = 13


def _pe_header_layout(data: bytes) -> tuple[int, int, int, int, int]:
    """Return (num_sections, sections_off, dd_off, num_rvas, opt_end)."""
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise ValueError("Invalid Windows PE header (missing MZ signature)")
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 24 > len(data) or data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        raise ValueError("Invalid Windows PE signature")
    coff = e_lfanew + 4
    _, num_sections, _, _, _, opt_size, _ = struct.unpack_from("<HHIIIHH", data, coff)
    opt = coff + 20
    opt_end = opt + opt_size
    if opt_end > len(data) or opt_size < 2:
        raise ValueError("Truncated Windows PE optional header")
    magic = struct.unpack_from("<H", data, opt)[0]
    if magic == 0x20B:  # PE32+
        dd_count_off, dd_off = opt + 108, opt + 112
    elif magic == 0x10B:  # PE32
        dd_count_off, dd_off = opt + 92, opt + 96
    else:
        raise ValueError(f"Unsupported PE optional header magic: 0x{magic:x}")
    if dd_off + 16 > opt_end:
        raise ValueError("Truncated Windows PE data directories")
    num_rvas = struct.unpack_from("<I", data, dd_count_off)[0]
    return num_sections, opt_end, dd_off, num_rvas, opt_end


def _pe_sections(data: bytes, sections_off: int, num_sections: int) -> list[tuple[int, int, int]]:
    sections: list[tuple[int, int, int]] = []
    for idx in range(num_sections):
        sec = sections_off + idx * 40
        if sec + 40 > len(data):
            raise ValueError("Truncated Windows PE section table")
        _, _, vaddr, raw_size, raw_ptr = struct.unpack_from("<8sIIII", data, sec)
        sections.append((vaddr, raw_size, raw_ptr))
    return sections


def _rva_to_offset(rva: int, sections: list[tuple[int, int, int]], data_len: int) -> int:
    for vaddr, raw_size, raw_ptr in sections:
        if vaddr <= rva < vaddr + raw_size:
            offset = raw_ptr + (rva - vaddr)
            if offset < data_len:
                return offset
    raise ValueError(f"Could not map PE RVA 0x{rva:x} to file offset")


def _read_ascii_cstr(data: bytes, offset: int) -> str:
    end = data.find(b"\x00", offset)
    if end < 0:
        raise ValueError("Unterminated DLL name in Windows PE import table")
    return data[offset:end].decode("ascii")


def _read_import_table(
    data: bytes,
    table_rva: int,
    sections: list[tuple[int, int, int]],
    entry_size: int,
    name_field_offset: int,
) -> list[str]:
    imports: list[str] = []
    pos = _rva_to_offset(table_rva, sections, len(data))
    zero_entry = b"\x00" * entry_size
    while pos + entry_size <= len(data):
        if data[pos : pos + entry_size] == zero_entry:
            break
        name_rva = struct.unpack_from("<I", data, pos + name_field_offset)[0]
        if name_rva != 0:
            imports.append(_read_ascii_cstr(data, _rva_to_offset(name_rva, sections, len(data))))
        pos += entry_size
    return imports


def _data_directory(data: bytes, dd_off: int, num_rvas: int, opt_end: int, index: int) -> tuple[int, int]:
    entry_off = dd_off + index * 8
    if index >= num_rvas or entry_off + 8 > opt_end:
        return 0, 0
    return struct.unpack_from("<II", data, entry_off)


def parse_pe_imports(data: bytes) -> list[str]:
    """Return regular and delay-loaded DLL names from a PE32 or PE32+ image."""
    num_sections, sections_off, dd_off, num_rvas, opt_end = _pe_header_layout(data)
    sections = _pe_sections(data, sections_off, num_sections)

    import_rva, import_size = _data_directory(data, dd_off, num_rvas, opt_end, IMAGE_DIRECTORY_ENTRY_IMPORT)
    if import_rva == 0 or import_size == 0:
        raise ValueError("Windows PE import directory is empty")
    imports = _read_import_table(data, import_rva, sections, entry_size=20, name_field_offset=12)

    delay_rva, delay_size = _data_directory(data, dd_off, num_rvas, opt_end, IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT)
    if delay_rva != 0 and delay_size != 0:
        imports.extend(_read_import_table(data, delay_rva, sections, entry_size=32, name_field_offset=4))

    if not imports:
        raise ValueError("Windows PE import table listed zero DLLs")
    return imports


def inspect_linux_needed(executable: Path) -> list[str]:
    result = subprocess.run(
        ["readelf", "-d", str(executable)],
        check=True,
        capture_output=True,
        text=True,
    )
    needed = re.findall(r"\(NEEDED\)\s+Shared library:\s+\[([^\]]+)\]", result.stdout)
    if not needed:
        raise ValueError(f"readelf reported zero DT_NEEDED entries for {executable}")
    return needed


def inspect_macos_libs(executable: Path) -> list[str]:
    result = subprocess.run(
        ["otool", "-L", str(executable)],
        check=True,
        capture_output=True,
        text=True,
    )
    lines = [line.strip() for line in result.stdout.splitlines()[1:] if line.strip()]
    libs = [line.split(" ", maxsplit=1)[0] for line in lines]
    if not libs:
        raise ValueError(f"otool -L reported zero linked libraries for {executable}")
    return libs


def inspect_dependencies(executable: Path, system_name: str) -> list[str]:
    normalized = system_name.lower()
    if normalized == "linux":
        return inspect_linux_needed(executable)
    if normalized == "darwin":
        return inspect_macos_libs(executable)
    if normalized == "windows":
        return parse_pe_imports(executable.read_bytes())
    raise ValueError(f"Unsupported system name for PC/SC link check: {system_name!r}")


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--executable", required=True, type=Path)
    parser.add_argument("--system", required=True)
    args = parser.parse_args(argv)

    deps = inspect_dependencies(args.executable, args.system)
    forbidden = [
        dep for dep in deps if any(marker in dep.lower() for marker in FORBIDDEN_SUBSTRINGS)
    ]
    if forbidden:
        print(
            f"ERROR: Client-only binary {args.executable} links forbidden PC/SC libraries: "
            + ", ".join(forbidden),
            file=sys.stderr,
        )
        return 1
    print(f"OK: {args.executable} links zero PC/SC libraries ({len(deps)} dependencies checked).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
