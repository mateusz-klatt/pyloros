"""Require a hit on every production line reported by the platform compiler."""

import json
from pathlib import Path
import subprocess
import sys
import xml.etree.ElementTree as ET


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def gcovr_counts():
    for source in ET.parse("build/coverage.xml").findall("file"):
        path = Path(source.attrib["path"])
        lines = source.findall("lineToCover")
        missed = [line.attrib["lineNumber"] for line in lines if line.attrib["covered"] != "true"]
        if missed:
            print(f"{path}: uncovered lines {', '.join(missed)}")
        yield path.resolve(), len(lines) - len(missed), len(lines)


def llvm_counts():
    # Include every executable and loadable library, including test binaries
    # that link the production objects against a simulated PC/SC backend.
    build = Path("build")
    reply = build / ".cmake/api/v1/reply"
    index = read_json(sorted(reply.glob("index-*.json"))[-1])
    model = read_json(reply / index["reply"]["codemodel-v2"]["jsonFile"])
    binaries = []
    for target in model["configurations"][0]["targets"]:
        detail = read_json(reply / target["jsonFile"])
        if detail["type"] in ("EXECUTABLE", "SHARED_LIBRARY", "MODULE_LIBRARY"):
            binaries.append(build / detail["artifacts"][0]["path"])
    if not binaries:
        sys.exit("No executable or library targets found in the CMake build")

    prefix = ["xcrun"] if sys.platform == "darwin" else []
    profile = build / "coverage.profdata"
    subprocess.run([*prefix, "llvm-profdata", "merge", "-sparse", build / "profiles",
                    "-o", profile], check=True)
    command = [*prefix, "llvm-cov", "export", "-summary-only",
               f"-instr-profile={profile}", binaries[0]]
    for binary in binaries[1:]:
        command.extend(["-object", binary])
    result = subprocess.run(command, check=True, stdout=subprocess.PIPE)
    for source in json.loads(result.stdout)["data"][0]["files"]:
        path = Path(source["filename"]).resolve()
        if path.is_relative_to(Path.cwd() / "src") or path.is_relative_to(Path.cwd() / "include"):
            lines = source["summary"]["lines"]
            yield path, lines["covered"], lines["count"]


def main():
    root = Path.cwd()
    database = read_json(Path("build/compile_commands.json"))
    compiled = {(Path(entry["directory"]) / entry["file"]).resolve() for entry in database}
    production = {path for path in compiled if path.is_relative_to(root / "src")}
    if not production:
        sys.exit("No compiled production units found")

    observed = set()
    total = 0
    hits = 0
    counts = llvm_counts() if sys.argv[1:] == ["--llvm"] else gcovr_counts()
    for path, covered, count in counts:
        if count:
            observed.add(path)
        if covered != count:
            print(f"{path.relative_to(root)}: covered {covered}/{count} lines")
        total += count
        hits += covered

    missing = production - observed
    for path in sorted(missing):
        print(f"{path.relative_to(root)}: compiled unit missing from coverage")
    print(f"Covered {hits}/{total} production lines.")
    if missing or hits != total or total == 0:
        sys.exit(1)


if __name__ == "__main__":
    main()
