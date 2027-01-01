"""Writes the size and the SHA-256 of piped.exe into COMMAND in piped_trial.py."""
import re
from hashlib import sha256
from pathlib import Path
program, text = Path("piped.exe").read_bytes(), Path("piped_trial.py").read_text(encoding="ascii")
for pattern, value in ((r"byte\[\] \d+;", f"byte[] {len(program)};"), (r"'[0-9A-F]{64}'", "'" + sha256(program).hexdigest().upper() + "'")):
    text, count = re.subn(pattern, lambda _: value, text)
    assert count == 1, pattern
Path("piped_trial.py").write_text(text, encoding="ascii", newline="\n")
