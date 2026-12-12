"""Require a hit on every reported production line in this platform's build."""

import json
from pathlib import Path
import sys
import xml.etree.ElementTree as ET


def main():
    root = Path.cwd()
    database = json.loads(Path("build/compile_commands.json").read_text(encoding="utf-8"))
    compiled = {(Path(entry["directory"]) / entry["file"]).resolve() for entry in database}
    production = {path for path in compiled if path.is_relative_to(root / "src")}
    if not production:
        sys.exit("No compiled production units found")

    report = ET.parse("build/coverage.xml")
    observed = set()
    total = 0
    uncovered = 0
    for source in report.findall("file"):
        path = (root / source.attrib["path"]).resolve()
        lines = source.findall("lineToCover")
        if lines:
            observed.add(path)
        total += len(lines)
        missed = [line.attrib["lineNumber"] for line in lines if line.attrib["covered"] != "true"]
        if missed:
            print(f"{path.relative_to(root)}: uncovered lines {', '.join(missed)}")
            uncovered += len(missed)

    missing = production - observed
    for path in sorted(missing):
        print(f"{path.relative_to(root)}: compiled unit missing from coverage")
    print(f"Covered {total - uncovered}/{total} production lines.")
    if missing or uncovered or total == 0:
        sys.exit(1)


if __name__ == "__main__":
    main()
