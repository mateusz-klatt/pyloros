#!/usr/bin/env python3
"""Build and check the OpenSSL that the Windows release files contain.

Windows has no OpenSSL of its own, so pylorosctl.exe and pyloros.dll carry a static copy.
This script builds that copy from the official source archive. The release does not use the
OpenSSL on the GitHub runner: its version depends on the image and can be out of support.

docs/release.md describes how to move to a newer OpenSSL.
"""

import argparse
import datetime
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
import zipfile


OPENSSL_VERSION = "3.5.10"
OPENSSL_DATE = datetime.date(2026, 12, 1)
OPENSSL_SHA256 = "809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03"
# The last day of security support for this series:
# https://openssl-library.org/policies/releasestrat/
OPENSSL_SUPPORT_END = datetime.date(2030, 4, 8)
OPENSSL_URL = (
    "https://github.com/openssl/openssl/releases/download/"
    f"openssl-{OPENSSL_VERSION}/openssl-{OPENSSL_VERSION}.tar.gz"
)
OPENSSL_RELEASES_API = "https://api.github.com/repos/openssl/openssl/releases"

# The runner has no NASM. Without it OpenSSL builds a C version of AES whose timing
# depends on the key.
NASM_VERSION = "2.16.03"
NASM_SHA256 = "3ee4782247bcb874378d02f7eab4e294a84d3d15f3f6ee2de2f47a46aa7226e6"
NASM_URL = (
    f"https://www.nasm.us/pub/nasm/releasebuilds/{NASM_VERSION}/win64/"
    f"nasm-{NASM_VERSION}-win64.zip"
)

# OpenSSL needs a native Windows Perl. In Git Bash, `perl` is the one that comes with Git.
PERL = r"C:\Strawberry\perl\bin\perl.exe"

# OpenSSL stores these paths and reads its configuration from the second one. Only an
# administrator can write there, so never point them at the build directory.
PREFIX = r"C:\Program Files\OpenSSL"
OPENSSLDIR = r"C:\Program Files\Common Files\SSL"
# no-legacy: without modules, the old algorithms would become part of the library.
CONFIGURE_OPTIONS = (
    "VC-WIN64A",
    "no-shared",
    "no-module",
    "no-legacy",
    "no-engine",
    "no-apps",
    "no-tests",
    "no-docs",
)

DOWNLOAD_ATTEMPTS = 3
HTTP_TIMEOUT_SECONDS = 60
RELEASES_PER_PAGE = 100
MAX_RELEASE_PAGES = 10
FAILURE_LOG_LINES = 60
VERSION_TEXT_PATTERN = re.compile(rb"OpenSSL \d+\.\d+\.\d+[0-9A-Za-z.+-]* \d{1,2} [A-Z][a-z]{2} \d{4}")


def version_text() -> str:
    """Return the text that this OpenSSL puts into every program that contains it."""
    return f"OpenSSL {OPENSSL_VERSION} {OPENSSL_DATE.day} {OPENSSL_DATE:%b %Y}"


def download(url: str, sha256: str, target: Path) -> None:
    for attempt in range(1, DOWNLOAD_ATTEMPTS + 1):
        try:
            with urllib.request.urlopen(url, timeout=HTTP_TIMEOUT_SECONDS) as response:
                data = response.read()
            break
        except (OSError, http.client.HTTPException) as err:
            if attempt == DOWNLOAD_ATTEMPTS:
                raise ValueError(f"Cannot download {url}: {err}") from err
            time.sleep(5 * attempt)
    actual = hashlib.sha256(data).hexdigest()
    if actual != sha256:
        raise ValueError(f"Wrong SHA-256 of {url}: expected {sha256}, got {actual}")
    target.write_bytes(data)


def msvc_environment() -> dict[str, str]:
    """Return the variables of the 64-bit Visual Studio 2022 command prompt."""
    vswhere = os.path.join(
        os.environ["ProgramFiles(x86)"], "Microsoft Visual Studio", "Installer", "vswhere.exe"
    )
    studio = subprocess.run(
        [
            vswhere,
            "-latest",
            "-version",
            "[17.0,18.0)",
            "-products",
            "*",
            "-requires",
            "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
            "-property",
            "installationPath",
        ],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    if not studio:
        raise ValueError("Visual Studio 2022 with the C++ tools was not found")
    batch = os.path.join(studio, "VC", "Auxiliary", "Build", "vcvars64.bat")
    listing = subprocess.run(
        ["cmd.exe", "/d", "/c", "call", batch, ">nul", "&&", "set"],
        check=True,
        capture_output=True,
        encoding="oem",
    ).stdout
    # Windows ignores the case of these names, but a Python dictionary does not.
    return {
        name.upper(): value
        for name, separator, value in (line.partition("=") for line in listing.splitlines())
        if name and separator
    }


def run_step(command: list[str], source: Path, env: dict[str, str]) -> None:
    """Run one build step. Show its long output only if it fails, and then only the end."""
    started = time.monotonic()
    log = source / "pyloros-build.log"
    with log.open("wb") as output:
        status = subprocess.run(
            command, cwd=source, env=env, stdout=output, stderr=subprocess.STDOUT, check=False
        ).returncode
    if status != 0:
        lines = log.read_text(encoding="utf-8", errors="replace").splitlines()
        print("\n".join(lines[-FAILURE_LOG_LINES:]), file=sys.stderr)
        raise ValueError(f"OpenSSL build step failed with status {status}: {' '.join(command)}")
    print(f"{time.monotonic() - started:4.0f} s  {' '.join(command)}", flush=True)


def build(out_dir: Path) -> None:
    """Build the static /MT libraries and put them, with the headers, into out_dir."""
    if out_dir.exists():
        raise ValueError(f"{out_dir} already exists")
    with tempfile.TemporaryDirectory(
        prefix="openssl-build-", dir=out_dir.parent, ignore_cleanup_errors=True
    ) as tmp:
        work = Path(tmp)
        source_archive = work / "openssl.tar.gz"
        download(OPENSSL_URL, OPENSSL_SHA256, source_archive)
        with tarfile.open(source_archive) as archive:
            archive.extractall(work, filter="data")
        nasm_archive = work / "nasm.zip"
        download(NASM_URL, NASM_SHA256, nasm_archive)
        with zipfile.ZipFile(nasm_archive) as archive:
            archive.extractall(work)

        env = msvc_environment()
        env["PATH"] = os.pathsep.join([str(work / f"nasm-{NASM_VERSION}"), env["PATH"]])
        release_time = datetime.datetime.combine(
            OPENSSL_DATE, datetime.time(), tzinfo=datetime.timezone.utc
        )
        env["SOURCE_DATE_EPOCH"] = str(int(release_time.timestamp()))
        nmake = shutil.which("nmake", path=env["PATH"])
        if nmake is None:
            raise ValueError("nmake was not found in the Visual Studio environment")

        source = work / f"openssl-{OPENSSL_VERSION}"
        # Error messages name the source file. Keep the build directory out of them, so that
        # every build gives the same files. OpenSSL records the flags of Configure, but not these.
        env["CL"] = f'/experimental:deterministic /pathmap:"{source}"=.'
        env.pop("_CL_", None)  # The compiler reads this after the command line, so it could change any option.
        stage = work / "stage"
        run_step(
            [PERL, "Configure", *CONFIGURE_OPTIONS, f"--prefix={PREFIX}", f"--openssldir={OPENSSLDIR}"],
            source,
            env,
        )
        run_step([nmake, "/nologo", "/s", "build_libs"], source, env)
        run_step([nmake, "/nologo", "/s", "install_dev", f"DESTDIR={stage}"], source, env)

        # DESTDIR replaces the drive letter of PREFIX.
        installed = stage.joinpath(*PREFIX.split("\\")[1:])
        for name in ("include/openssl/ssl.h", "lib/libcrypto.lib", "lib/libssl.lib"):
            if not (installed / name).is_file():
                raise ValueError(f"The OpenSSL build did not install {name}")
        shutil.move(installed, out_dir)
    print(f"Built {version_text()} in {out_dir}")


def verify(path: Path) -> None:
    """Check that a file contains the pinned OpenSSL and no other one."""
    found = {match.decode("ascii") for match in VERSION_TEXT_PATTERN.findall(path.read_bytes())}
    if found != {version_text()}:
        raise ValueError(
            f"{path.name} must contain {version_text()}, found: {', '.join(sorted(found)) or 'none'}"
        )
    print(f"{path.name}: {version_text()}")


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError(f"Unexpected HTTP {code} redirect from {req.full_url}")


def fetch_releases(page: int, token: str) -> list[dict]:
    request = urllib.request.Request(
        f"{OPENSSL_RELEASES_API}?per_page={RELEASES_PER_PAGE}&page={page}",
        headers={"Accept": "application/vnd.github+json", "User-Agent": "pyloros-openssl-check"},
    )
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    opener = urllib.request.build_opener(_NoRedirectHandler())
    with opener.open(request, timeout=HTTP_TIMEOUT_SECONDS) as response:
        releases = json.loads(response.read())
    if not isinstance(releases, list):
        raise ValueError("The list of OpenSSL releases is not a JSON array")
    return releases


def newest_patch(token: str) -> str:
    """Return the newest published version of the pinned series, such as 3.5.10."""
    series, _, pinned = OPENSSL_VERSION.rpartition(".")
    tag_pattern = re.compile(rf"openssl-{re.escape(series)}\.(\d+)")
    patches: set[int] = set()
    for page in range(1, MAX_RELEASE_PAGES + 1):
        releases = fetch_releases(page, token)
        for release in releases:
            match = tag_pattern.fullmatch(release["tag_name"])
            if match and not release["draft"] and not release["prerelease"]:
                patches.add(int(match[1]))
        # The list starts with the newest release, so later pages only have older ones.
        if int(pinned) in patches:
            return f"{series}.{max(patches)}"
        if len(releases) < RELEASES_PER_PAGE:
            break
    raise ValueError(f"OpenSSL {OPENSSL_VERSION} is not in the list of published releases")


def check_pin(today: datetime.date, token: str) -> None:
    """Check that the pinned version is the newest one of a series that is still supported."""
    if today > OPENSSL_SUPPORT_END:
        raise ValueError(
            f"Support for the series of OpenSSL {OPENSSL_VERSION} ended on {OPENSSL_SUPPORT_END}. "
            "Move to a supported LTS series."
        )
    newest = newest_patch(token)
    if newest != OPENSSL_VERSION:
        raise ValueError(
            f"OpenSSL {newest} is available, but Windows releases use {OPENSSL_VERSION}. "
            "Update it first: docs/release.md, Updating OpenSSL for Windows."
        )
    print(f"OpenSSL {OPENSSL_VERSION} is the newest release of its series")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    build_parser = commands.add_parser("build", help="build the pinned OpenSSL on Windows")
    build_parser.add_argument("out_dir", type=Path, help="new directory for the libraries and headers")
    verify_parser = commands.add_parser("verify", help="check which OpenSSL files contain")
    verify_parser.add_argument("files", type=Path, nargs="+")
    pin_parser = commands.add_parser("check-pin", help="check that the pinned version is up to date")
    pin_parser.add_argument("--warn-only", action="store_true", help="report a problem but succeed")
    args = parser.parse_args(argv)

    try:
        if args.command == "build":
            build(args.out_dir.absolute())
        elif args.command == "verify":
            for path in args.files:
                verify(path)
        else:
            check_pin(
                datetime.datetime.now(datetime.timezone.utc).date(), os.environ.get("GITHUB_TOKEN", "")
            )
    except (
        OSError,
        ValueError,
        KeyError,
        http.client.HTTPException,
        subprocess.CalledProcessError,
    ) as err:
        if args.command == "check-pin" and args.warn_only:
            print(f"::warning title=OpenSSL for Windows::{err}")
            return 0
        sys.exit(f"windows_openssl: {err}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
