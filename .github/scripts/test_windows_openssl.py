"""Unit tests for .github/scripts/windows_openssl.py."""

import contextlib
import datetime
import hashlib
import http.client
import io
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock
import zipfile

sys.path.insert(0, str(Path(__file__).parent))
import windows_openssl as wo


TODAY = datetime.date(2027, 1, 1)
SERIES, _, PINNED_PATCH = wo.OPENSSL_VERSION.rpartition(".")
NEXT_VERSION = f"{SERIES}.{int(PINNED_PATCH) + 1}"


def release(version: str, *, draft: bool = False, prerelease: bool = False) -> dict:
    return {"tag_name": f"openssl-{version}", "draft": draft, "prerelease": prerelease}


def run_main(*args: str) -> str:
    output = io.StringIO()
    with contextlib.redirect_stdout(output):
        status = wo.main(list(args))
    if status != 0:
        raise AssertionError(f"unexpected status {status}")
    return output.getvalue()


class PinTest(unittest.TestCase):
    def check(self, *pages: list[dict], today: datetime.date = TODAY) -> None:
        with (
            mock.patch.object(wo, "fetch_releases", side_effect=[*pages, AssertionError("extra page")]),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            wo.check_pin(today, "token")

    def test_constants_describe_one_lts_release(self):
        self.assertRegex(wo.OPENSSL_VERSION, r"^3\.5\.\d+$")
        self.assertRegex(wo.OPENSSL_SHA256, r"^[0-9a-f]{64}$")
        self.assertRegex(wo.NASM_SHA256, r"^[0-9a-f]{64}$")
        self.assertLess(wo.OPENSSL_DATE, wo.OPENSSL_SUPPORT_END)
        self.assertTrue(wo.OPENSSL_URL.endswith(f"/openssl-{wo.OPENSSL_VERSION}.tar.gz"))

    def test_accepts_the_newest_patch(self):
        self.check([release("4.1.1"), release(wo.OPENSSL_VERSION), release("3.6.5"), release("3.5.9")])

    def test_refuses_an_older_patch(self):
        # Releases of one day have no fixed order in the list.
        for page in (
            [release(NEXT_VERSION), release(wo.OPENSSL_VERSION)],
            [release(wo.OPENSSL_VERSION), release(NEXT_VERSION)],
        ):
            with (
                self.subTest(page=page),
                self.assertRaisesRegex(ValueError, f"{re.escape(NEXT_VERSION)} is available"),
            ):
                self.check(page)

    def test_ignores_drafts_prereleases_and_other_series(self):
        self.check(
            [
                release(NEXT_VERSION, draft=True),
                release(NEXT_VERSION, prerelease=True),
                release(f"{NEXT_VERSION}-beta1"),
                release("3.50.99"),
                release("4.0.99"),
                release(wo.OPENSSL_VERSION),
            ]
        )

    def test_reads_pages_until_it_finds_the_pinned_release(self):
        full_page = [release(f"4.9.{n}") for n in range(wo.RELEASES_PER_PAGE)]
        self.check(full_page, [release(wo.OPENSSL_VERSION)])
        with self.assertRaisesRegex(ValueError, "is available"):
            self.check([release(NEXT_VERSION), *full_page[1:]], [release(wo.OPENSSL_VERSION)])

    def test_refuses_a_list_without_the_pinned_release(self):
        for page in ([], [release("4.1.1")], [release(NEXT_VERSION)]):
            with self.subTest(page=page), self.assertRaisesRegex(ValueError, "not in the list"):
                self.check(page)

    def test_refuses_a_series_without_support(self):
        pinned = [release(wo.OPENSSL_VERSION)]
        self.check(pinned, today=wo.OPENSSL_SUPPORT_END)
        with self.assertRaisesRegex(ValueError, "Support .* ended"):
            self.check(pinned, today=wo.OPENSSL_SUPPORT_END + datetime.timedelta(days=1))

    def test_release_stops_and_staging_warns(self):
        problems = (
            {"return_value": [release(NEXT_VERSION), release(wo.OPENSSL_VERSION)]},
            {"side_effect": OSError("no network")},
            {"side_effect": http.client.IncompleteRead(b"[")},
        )
        for problem in problems:
            with self.subTest(problem=problem), mock.patch.object(wo, "fetch_releases", **problem):
                with self.assertRaises(SystemExit) as stopped:
                    run_main("check-pin")
                self.assertNotIn(stopped.exception.code, (0, None))
                self.assertIn("::warning", run_main("check-pin", "--warn-only"))

    def test_sends_the_token_only_to_the_github_api(self):
        handler = wo._NoRedirectHandler()
        request = mock.Mock(full_url=wo.OPENSSL_RELEASES_API)
        with self.assertRaisesRegex(ValueError, "redirect"):
            handler.redirect_request(request, None, 302, "Found", {}, "https://example.com/")

        opener = mock.MagicMock()
        opener.open.return_value.__enter__.return_value.read.return_value = b"[]"
        with mock.patch.object(wo.urllib.request, "build_opener", return_value=opener) as build_opener:
            self.assertEqual(wo.fetch_releases(2, "secret"), [])
        self.assertIsInstance(build_opener.call_args.args[0], wo._NoRedirectHandler)
        sent = opener.open.call_args.args[0]
        self.assertEqual(sent.full_url, f"{wo.OPENSSL_RELEASES_API}?per_page=100&page=2")
        self.assertEqual(sent.get_header("Authorization"), "Bearer secret")


class VerifyTest(unittest.TestCase):
    def verify(self, data: bytes) -> str:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "pyloros.dll"
            path.write_bytes(data)
            return run_main("verify", str(path))

    def test_accepts_only_the_pinned_version(self):
        pinned = wo.version_text().encode("ascii")
        self.assertIn(wo.version_text(), self.verify(b"MZ\0" + pinned + b"\0OpenSSL RSA method\0" + pinned))
        other = b"OpenSSL 3.6.5 29 Sep 2026"
        for data in (b"MZ", other, pinned + b"\0" + other, pinned.replace(b" 2026", b" 2025")):
            with self.subTest(data=data), self.assertRaisesRegex(SystemExit, "must contain"):
                self.verify(data)

    def test_version_text_has_the_form_that_openssl_uses(self):
        with (
            mock.patch.object(wo, "OPENSSL_VERSION", "3.5.10"),
            mock.patch.object(wo, "OPENSSL_DATE", datetime.date(2026, 12, 1)),
        ):
            self.assertEqual(wo.version_text(), "OpenSSL 3.5.10 1 Dec 2026")


class DownloadTest(unittest.TestCase):
    def download(self, replies: list, sha256: str) -> bytes | None:
        target_data = None
        with (
            tempfile.TemporaryDirectory() as tmp,
            mock.patch.object(wo.time, "sleep"),
            mock.patch.object(wo.urllib.request, "urlopen", side_effect=replies),
        ):
            target = Path(tmp) / "archive"
            try:
                wo.download("https://example.com/archive", sha256, target)
            finally:
                if target.exists():
                    target_data = target.read_bytes()
                self.saved = target_data
        return target_data

    def test_keeps_only_the_expected_content(self):
        digest = hashlib.sha256(b"good").hexdigest()
        self.assertEqual(self.download([io.BytesIO(b"good")], digest), b"good")
        with self.assertRaisesRegex(ValueError, "Wrong SHA-256"):
            self.download([io.BytesIO(b"bad")], digest)
        self.assertIsNone(self.saved)

    def test_tries_again_after_a_network_error(self):
        digest = hashlib.sha256(b"good").hexdigest()
        error = wo.urllib.error.URLError("reset")
        self.assertEqual(self.download([error, error, io.BytesIO(b"good")], digest), b"good")
        with self.assertRaisesRegex(ValueError, "Cannot download"):
            self.download([error] * wo.DOWNLOAD_ATTEMPTS, digest)


class BuildTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.out_dir = self.root / "openssl"
        self.steps: list[tuple[list[str], dict[str, str]]] = []
        self.failing_step = ""
        self.installed = ("include/openssl/ssl.h", "lib/libcrypto.lib", "lib/libssl.lib")
        for patch in (
            mock.patch.object(wo, "download", side_effect=self.fake_download),
            mock.patch.object(wo, "msvc_environment", return_value={"PATH": "msvc-tools", "_CL_": "/MD"}),
            mock.patch.object(wo.shutil, "which", return_value="nmake.exe"),
            mock.patch.object(wo.subprocess, "run", side_effect=self.fake_run),
        ):
            patch.start()
            self.addCleanup(patch.stop)

    def fake_download(self, url: str, sha256: str, target: Path) -> None:
        if url == wo.OPENSSL_URL:
            self.assertEqual(sha256, wo.OPENSSL_SHA256)
            with tarfile.open(target, "w:gz") as archive:
                archive.addfile(tarfile.TarInfo(f"openssl-{wo.OPENSSL_VERSION}/Configure"), io.BytesIO())
        else:
            self.assertEqual((url, sha256), (wo.NASM_URL, wo.NASM_SHA256))
            with zipfile.ZipFile(target, "w") as archive:
                archive.writestr(f"nasm-{wo.NASM_VERSION}/nasm.exe", b"MZ")

    def fake_run(self, command, *, cwd, env, stdout, stderr, check):
        self.assertTrue((Path(cwd) / "Configure").is_file())
        self.steps.append((command, env))
        stdout.write(b"first line\n" + b"noise\n" * wo.FAILURE_LOG_LINES + b"fatal error\n")
        if self.failing_step and self.failing_step in command:
            return subprocess.CompletedProcess(command, 2)
        destination = command[-1].partition("DESTDIR=")[2]
        if destination:
            for name in self.installed:
                path = Path(destination) / "Program Files" / "OpenSSL" / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"built")
        return subprocess.CompletedProcess(command, 0)

    def test_builds_static_libraries_with_protected_paths(self):
        output = run_main("build", str(self.out_dir))
        self.assertIn(wo.version_text(), output)
        self.assertEqual(
            sorted(p.relative_to(self.out_dir).as_posix() for p in self.out_dir.rglob("*") if p.is_file()),
            sorted(self.installed),
        )
        self.assertEqual([path.name for path in self.root.iterdir()], ["openssl"])

        configure, build_libs, install = (command for command, _ in self.steps)
        self.assertEqual(configure[:3], [wo.PERL, "Configure", "VC-WIN64A"])
        self.assertIn("no-shared", configure)
        self.assertIn(r"--prefix=C:\Program Files\OpenSSL", configure)
        self.assertIn(r"--openssldir=C:\Program Files\Common Files\SSL", configure)
        self.assertEqual(build_libs, ["nmake.exe", "/nologo", "/s", "build_libs"])
        self.assertEqual(install[:4], ["nmake.exe", "/nologo", "/s", "install_dev"])
        for _, env in self.steps:
            self.assertNotIn("_CL_", env)
            self.assertRegex(env["PATH"], rf"nasm-{re.escape(wo.NASM_VERSION)}.msvc-tools$")
            self.assertRegex(
                env["CL"], rf'^/experimental:deterministic /pathmap:".*openssl-{re.escape(wo.OPENSSL_VERSION)}"=\.$'
            )
            self.assertEqual(
                datetime.datetime.fromtimestamp(int(env["SOURCE_DATE_EPOCH"]), datetime.timezone.utc),
                datetime.datetime.combine(
                    wo.OPENSSL_DATE, datetime.time(), tzinfo=datetime.timezone.utc
                ),
            )

    def test_does_not_replace_a_directory(self):
        self.out_dir.mkdir()
        with self.assertRaisesRegex(SystemExit, "already exists"):
            run_main("build", str(self.out_dir))
        self.assertEqual(self.steps, [])

    def test_failure_shows_the_end_of_the_log(self):
        self.failing_step = "build_libs"
        errors = io.StringIO()
        with contextlib.redirect_stderr(errors), self.assertRaisesRegex(SystemExit, "build_libs"):
            run_main("build", str(self.out_dir))
        self.assertIn("fatal error", errors.getvalue())
        self.assertNotIn("first line", errors.getvalue())
        self.assertFalse(self.out_dir.exists())

    def test_refuses_an_incomplete_installation(self):
        self.installed = ("include/openssl/ssl.h", "lib/libcrypto.lib")
        with self.assertRaisesRegex(SystemExit, "libssl.lib"):
            run_main("build", str(self.out_dir))
        self.assertFalse(self.out_dir.exists())


class MsvcEnvironmentTest(unittest.TestCase):
    def environment(self, studio: str, listing: str = "") -> tuple[dict[str, str], mock.Mock]:
        replies = [mock.Mock(stdout=studio), mock.Mock(stdout=listing)]
        with (
            mock.patch.dict(wo.os.environ, {"ProgramFiles(x86)": "C:/Program Files (x86)"}),
            mock.patch.object(wo.subprocess, "run", side_effect=replies) as run,
        ):
            return wo.msvc_environment(), run

    def test_reads_the_variables_of_the_command_prompt(self):
        env, run = self.environment(
            "C:/Studio\n", "Path=C:\\tools;C:\\more\r\nLIB=a=b\r\n\r\nnot a variable\r\n"
        )
        self.assertEqual(env, {"PATH": "C:\\tools;C:\\more", "LIB": "a=b"})
        self.assertIn("vcvars64.bat", " ".join(run.call_args.args[0]))

    def test_refuses_a_computer_without_visual_studio(self):
        with self.assertRaisesRegex(ValueError, "Visual Studio 2022"):
            self.environment("\n")


if __name__ == "__main__":
    unittest.main()
