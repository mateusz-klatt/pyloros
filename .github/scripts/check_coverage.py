"""Require complete production line coverage and LLVM source branch coverage."""

import argparse
import json
from pathlib import Path
import re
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
        yield path.resolve(), {"lines": (len(lines) - len(missed), len(lines))}


def llvm_counts(build):
    # Include every executable and loadable library, including test binaries
    # that link the production objects against a simulated PC/SC backend.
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
            summary = source["summary"]
            if summary["lines"]["covered"] != summary["lines"]["count"]:
                shown = subprocess.run([*prefix, "llvm-cov", "show", *command[command.index("export") + 2:],
                                        path], check=True, stdout=subprocess.PIPE).stdout
                missed = re.findall(rb"^ *(\d+)\| *0\|", shown, re.MULTILINE)
                print(f"{path}: uncovered lines {', '.join(dict.fromkeys(n.decode() for n in missed))}")
            yield path, {key: (summary[key]["covered"], summary[key]["count"])
                         for key in ("lines", "branches")}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--llvm", nargs="?", type=Path, const=Path("build"), metavar="BUILD_DIR")
    args = parser.parse_args()
    root = Path.cwd()
    build = args.llvm or Path("build")
    database = read_json(build / "compile_commands.json")
    compiled = {(Path(entry["directory"]) / entry["file"]).resolve() for entry in database}
    production = {path for path in compiled if path.is_relative_to(root / "src")}
    if not production:
        sys.exit("No compiled production units found")

    observed = set()
    metrics = ("lines", "branches") if args.llvm else ("lines",)
    hits = dict.fromkeys(metrics, 0)
    totals = dict.fromkeys(metrics, 0)
    counts = llvm_counts(build) if args.llvm else gcovr_counts()
    for path, results in counts:
        if results["lines"][1]:
            observed.add(path)
        for key, (covered, count) in results.items():
            if covered != count:
                print(f"{path.relative_to(root)}: covered {covered}/{count} {key}")
            totals[key] += count
            hits[key] += covered

    missing = production - observed
    for path in sorted(missing):
        print(f"{path.relative_to(root)}: compiled unit missing from coverage")
    for key in metrics:
        print(f"Covered {hits[key]}/{totals[key]} production {key}.")
    if missing or hits != totals or not all(totals.values()):
        sys.exit(1)


if __name__ == "__main__":
    main()
