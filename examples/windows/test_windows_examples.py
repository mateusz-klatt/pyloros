#!/usr/bin/env python3
"""Validate native Windows deployment PowerShell scripts and guide."""

import argparse
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest


REPO_ROOT = Path(__file__).resolve().parent.parent.parent
WINDOWS_DIR = REPO_ROOT / "examples" / "windows"
PYLOROSCTL_PATH: Path | None = None

PS_SCRIPTS = (
    "init-pki.ps1",
    "export-token-keys.ps1",
    "install-firewall.ps1",
    "uninstall-firewall.ps1",
    "run-proxy.ps1",
)


def powershell_command() -> str:
    if sys.platform == "win32":
        return shutil.which("powershell.exe") or r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
    return shutil.which("pwsh") or "pwsh"


class WindowsDeploymentExamplesTest(unittest.TestCase):
    def test_expected_files_exist_utf8_no_bom_and_strict_mode(self) -> None:
        readme = WINDOWS_DIR / "README.md"
        self.assertTrue(readme.is_file(), f"Missing {readme}")
        readme_bytes = readme.read_bytes()
        self.assertFalse(readme_bytes.startswith(b"\xef\xbb\xbf"), "README.md must not have UTF-8 BOM")
        readme_text = readme_bytes.decode("utf-8")
        for script_name in PS_SCRIPTS:
            self.assertIn(script_name, readme_text)
        self.assertIn("pylorosctl.exe pki", readme_text)
        self.assertIn("serve-proxy", readme_text)

        for script_name in PS_SCRIPTS:
            path = WINDOWS_DIR / script_name
            self.assertTrue(path.is_file(), f"Missing {path}")
            raw = path.read_bytes()
            self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), f"{script_name} must not have UTF-8 BOM")
            text = raw.decode("utf-8")
            self.assertIn("Set-StrictMode -Version Latest", text, f"{script_name} missing StrictMode")
            self.assertIn("$ErrorActionPreference = 'Stop'", text, f"{script_name} missing ErrorActionPreference")
            code_only = re.sub(r"<#.*?#>", "", text, flags=re.DOTALL)
            code_only = "\n".join(line for line in code_only.splitlines() if not line.lstrip().startswith("#"))
            self.assertNotIn("wsl.exe", code_only.lower(), f"{script_name} must not depend on WSL")
            self.assertNotRegex(code_only, r"\bopenssl(\.exe)?\b", f"{script_name} must not depend on external openssl")

    def test_security_defaults_and_firewall_scoping(self) -> None:
        init_text = (WINDOWS_DIR / "init-pki.ps1").read_text(encoding="utf-8")
        self.assertIn("[string]$ListenHost = '127.0.0.1'", init_text)
        self.assertIn("icacls.exe", init_text)
        self.assertIn("--check-config", init_text)
        self.assertIn("UTF8Encoding($false)", init_text)

        fw_text = (WINDOWS_DIR / "install-firewall.ps1").read_text(encoding="utf-8")
        self.assertIn("#Requires -RunAsAdministrator", fw_text)
        self.assertIn("SupportsShouldProcess = $true", fw_text)
        self.assertIn("-Profile Private,Domain", fw_text)
        self.assertIn("0.0.0.0/0", fw_text)

        unfw_text = (WINDOWS_DIR / "uninstall-firewall.ps1").read_text(encoding="utf-8")
        self.assertIn("#Requires -RunAsAdministrator", unfw_text)
        self.assertIn("SupportsShouldProcess = $true", unfw_text)

    @unittest.skipUnless(sys.platform == "win32", "Windows PowerShell AST parse check runs on Windows")
    def test_powershell_ast_syntax_is_clean(self) -> None:
        ps = powershell_command()
        for script_name in PS_SCRIPTS:
            script_path = WINDOWS_DIR / script_name
            cmd = (
                "$tokens = $null; $errors = $null; "
                f"[void][System.Management.Automation.Language.Parser]::ParseFile('{script_path}', [ref]$tokens, [ref]$errors); "
                "if ($errors.Count -gt 0) { $errors | ForEach-Object { Write-Error $_.Message }; exit 1 }"
            )
            result = subprocess.run(
                [ps, "-NoProfile", "-NonInteractive", "-Command", cmd],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                result.returncode,
                0,
                f"PowerShell syntax error in {script_name}: {result.stderr}\n{result.stdout}",
            )

    def test_init_pki_end_to_end_with_compiled_pylorosctl(self) -> None:
        if PYLOROSCTL_PATH is None or sys.platform != "win32":
            self.skipTest("End-to-end Windows init-pki.ps1 check requires Windows and --pylorosctl")

        ps = powershell_command()
        with tempfile.TemporaryDirectory(prefix="pyloros-win-examples-") as tmp:
            out_dir = Path(tmp) / "stage"
            base_cmd = [
                ps,
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                str(WINDOWS_DIR / "init-pki.ps1"),
                "-Pylorosctl",
                str(PYLOROSCTL_PATH),
                "-OutDir",
                str(out_dir),
                "-ServerDns",
                "reader.test.internal",
                "-ClientName",
                "linux-box",
            ]
            first = subprocess.run(base_cmd, capture_output=True, text=True, check=False)
            self.assertEqual(first.returncode, 0, f"init-pki.ps1 failed:\n{first.stdout}\n{first.stderr}")
            self.assertIn("Proxy configuration OK", first.stdout)

            pki_dir = out_dir / "pki"
            for name in ("ca.pem", "ca.key", "server.pem", "server.key", "client.pem", "client.key"):
                self.assertTrue((pki_dir / name).is_file(), f"Missing generated PKI file: {name}")

            proxy_conf = (out_dir / "proxy.conf").read_text(encoding="utf-8")
            remote_conf = (out_dir / "remote.conf").read_text(encoding="utf-8")
            self.assertIn("listen_host = 127.0.0.1", proxy_conf)
            self.assertRegex(proxy_conf, r"allow_client = [0-9a-f]{64} linux-box")
            self.assertIn("server_dns_name = reader.test.internal", remote_conf)

            # Second run without -Force must fail cleanly.
            second = subprocess.run(base_cmd, capture_output=True, text=True, check=False)
            self.assertNotEqual(second.returncode, 0, "init-pki.ps1 should refuse overwrite without -Force")

            # Third run with -Force must succeed.
            third = subprocess.run(base_cmd + ["-Force"], capture_output=True, text=True, check=False)
            self.assertEqual(third.returncode, 0, f"init-pki.ps1 -Force failed:\n{third.stdout}\n{third.stderr}")


def main() -> int:
    global PYLOROSCTL_PATH
    parser = argparse.ArgumentParser(description="Validate Pyloros Windows deployment examples.")
    parser.add_argument(
        "--pylorosctl",
        type=Path,
        default=None,
        help="Optional path to compiled pylorosctl.exe for end-to-end init-pki.ps1 testing.",
    )
    args, remaining = parser.parse_known_args()
    PYLOROSCTL_PATH = args.pylorosctl
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(WindowsDeploymentExamplesTest)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
