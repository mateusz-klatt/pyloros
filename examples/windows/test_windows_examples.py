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


def windows_powershell_shells() -> list[str]:
    if sys.platform != "win32":
        return [shutil.which("pwsh") or "pwsh"]
    shells: list[str] = []
    win_ps = shutil.which("powershell.exe") or r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
    shells.append(win_ps)
    pwsh = shutil.which("pwsh")
    if pwsh:
        shells.append(pwsh)
    return shells


def powershell_command() -> str:
    return windows_powershell_shells()[0]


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
        self.assertIn("/etc/pyloros/remote/remote.conf", readme_text)
        self.assertIn("sudo pylorosctl remote check-config", readme_text)
        self.assertIn("Set-NetConnectionProfile", readme_text)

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
        self.assertIn("[string]$RemoteConfigLinuxDir = '/etc/pyloros/remote'", init_text)
        self.assertIn("Set-PrivateDirectoryAcl", init_text)
        self.assertIn("SetAccessRuleProtection($true, $false)", init_text)
        self.assertIn("S-1-5-18", init_text)
        self.assertIn("--check-config", init_text)
        self.assertIn("UTF8Encoding($false)", init_text)
        self.assertLess(
            init_text.index("Set-PrivateDirectoryAcl -Path $pkiDir"),
            init_text.index("'init-ca'"),
            "init-pki.ps1 must lock pki directory ACL before invoking init-ca",
        )

        export_text = (WINDOWS_DIR / "export-token-keys.ps1").read_text(encoding="utf-8")
        self.assertIn("Format-WindowsCommandLineArgument", export_text)
        self.assertIn("[string]$CaKey = ''", export_text)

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

    def _run_end_to_end_for_shell(self, ps: str) -> None:
        assert PYLOROSCTL_PATH is not None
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
            self.assertEqual(first.returncode, 0, f"[{ps}] init-pki.ps1 failed:\n{first.stdout}\n{first.stderr}")
            self.assertIn("Proxy configuration OK", first.stdout)

            pki_dir = out_dir / "pki"
            for name in ("ca.pem", "ca.key", "server.pem", "server.key", "client.pem", "client.key"):
                self.assertTrue((pki_dir / name).is_file(), f"[{ps}] Missing generated PKI file: {name}")

            proxy_conf = (out_dir / "proxy.conf").read_text(encoding="utf-8")
            remote_conf = (out_dir / "remote.conf").read_text(encoding="utf-8")
            self.assertIn("listen_host = 127.0.0.1", proxy_conf)
            self.assertRegex(proxy_conf, r"allow_client = [0-9a-f]{64} linux-box")
            self.assertIn("server_dns_name = reader.test.internal", remote_conf)
            self.assertIn("ca_cert = /etc/pyloros/remote/ca.pem", remote_conf)
            self.assertIn("client_key = /etc/pyloros/remote/client.key", remote_conf)

            # Verify protected NTFS ACLs (current user + SYSTEM only, inheritance disabled)
            # on the PKI directory and all generated private keys.
            acl_check = (
                "$cur = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value; "
                "$allowed = @($cur, 'S-1-5-18'); "
                f"$targets = @('{pki_dir}', '{pki_dir / 'ca.key'}', '{pki_dir / 'server.key'}', '{pki_dir / 'client.key'}'); "
                "foreach ($t in $targets) { "
                "  $acl = Get-Acl -LiteralPath $t; "
                "  if (-not $acl.AreAccessRulesProtected) { throw \"Unprotected ACL on $t\" } "
                "  foreach ($r in $acl.Access) { "
                "    $sid = $r.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value; "
                "    if ($r.IsInherited -or ($allowed -notcontains $sid)) { throw \"Unexpected ACE $sid on $t\" } "
                "  } "
                "}"
            )
            acl_res = subprocess.run(
                [ps, "-NoProfile", "-NonInteractive", "-Command", acl_check],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(acl_res.returncode, 0, f"[{ps}] ACL check failed:\n{acl_res.stdout}\n{acl_res.stderr}")

            # Early-failure test: invalid ServerDns fails in step 2 after ca.key is written;
            # pki/ and ca.key must still have protected ACLs.
            fail_dir = Path(tmp) / "early-fail"
            fail_res = subprocess.run(
                [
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
                    str(fail_dir),
                    "-ServerDns",
                    "bad..dns",
                    "-ClientName",
                    "linux-box",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(fail_res.returncode, 0, f"[{ps}] Invalid ServerDns must fail init-pki.ps1")
            fail_ca_key = fail_dir / "pki" / "ca.key"
            self.assertTrue(fail_ca_key.is_file(), f"[{ps}] Expected ca.key to exist before step 2 failed")
            fail_acl_check = (
                "$cur = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value; "
                "$allowed = @($cur, 'S-1-5-18'); "
                f"$acl = Get-Acl -LiteralPath '{fail_ca_key}'; "
                "if (-not $acl.AreAccessRulesProtected) { throw 'Early-fail ca.key has unprotected ACL' } "
                "foreach ($r in $acl.Access) { "
                "  $sid = $r.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value; "
                "  if ($r.IsInherited -or ($allowed -notcontains $sid)) { throw \"Unexpected ACE $sid\" } "
                "}"
            )
            fail_acl_res = subprocess.run(
                [ps, "-NoProfile", "-NonInteractive", "-Command", fail_acl_check],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                fail_acl_res.returncode,
                0,
                f"[{ps}] Early-failure ACL check failed:\n{fail_acl_res.stdout}\n{fail_acl_res.stderr}",
            )

            # Multi-word reader argument quoting test for export-token-keys.ps1 (PS 5.1 & PS 7 safe).
            # Use a guaranteed-nonexistent synthetic reader name so no physical reader is ever contacted.
            reader_name = "Pyloros Synthetic Missing Reader 0"
            export_res = subprocess.run(
                [
                    ps,
                    "-NoProfile",
                    "-NonInteractive",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-File",
                    str(WINDOWS_DIR / "export-token-keys.ps1"),
                    "-Pylorosctl",
                    str(PYLOROSCTL_PATH),
                    "-Mode",
                    "piv",
                    "-Reader",
                    reader_name,
                    "-OutDir",
                    str(Path(tmp) / "exported"),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(export_res.returncode, 0)
            combined = export_res.stdout + "\n" + export_res.stderr
            self.assertNotIn("Usage:", combined, f"[{ps}] Multi-word --reader was split:\n{combined}")
            self.assertIn("exit 1", combined, f"[{ps}] Expected runtime exit 1 (not usage exit 2):\n{combined}")

            # -CaKey must be rejected for -Mode piv.
            cakey_piv_res = subprocess.run(
                [
                    ps,
                    "-NoProfile",
                    "-NonInteractive",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-File",
                    str(WINDOWS_DIR / "export-token-keys.ps1"),
                    "-Pylorosctl",
                    str(PYLOROSCTL_PATH),
                    "-Mode",
                    "piv",
                    "-CaKey",
                    str(pki_dir / "ca.pem"),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(cakey_piv_res.returncode, 0)
            self.assertIn("-CaKey is only supported with -Mode emv", cakey_piv_res.stderr + cakey_piv_res.stdout)

            # Second run without -Force must fail cleanly.
            second = subprocess.run(base_cmd, capture_output=True, text=True, check=False)
            self.assertNotEqual(second.returncode, 0, f"[{ps}] init-pki.ps1 should refuse overwrite without -Force")

            # Inject a stale explicit grant for Authenticated Users (S-1-5-11) on pki/ and server.key,
            # then run init-pki.ps1 -Force and verify stale explicit ACEs are completely wiped.
            inject_stale_ace = (
                "$authUsers = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-11'); "
                "$di = New-Object System.IO.DirectoryInfo('" + str(pki_dir) + "'); "
                "$fi = New-Object System.IO.FileInfo('" + str(pki_dir / "server.key") + "'); "
                "$sec = [System.Security.AccessControl.AccessControlSections]::Access; "
                "$isDesktop = ($PSVersionTable.PSEdition -eq 'Desktop'); "
                "$d = if ($isDesktop) { [System.IO.Directory]::GetAccessControl($di.FullName, $sec) } "
                "else { [System.IO.FileSystemAclExtensions]::GetAccessControl($di, $sec) }; "
                "$inherit = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor "
                "[System.Security.AccessControl.InheritanceFlags]::ObjectInherit; "
                "$d.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule("
                "$authUsers, [System.Security.AccessControl.FileSystemRights]::ReadAndExecute, "
                "$inherit, [System.Security.AccessControl.PropagationFlags]::None, "
                "[System.Security.AccessControl.AccessControlType]::Allow))); "
                "if ($isDesktop) { [System.IO.Directory]::SetAccessControl($di.FullName, $d) } "
                "else { [System.IO.FileSystemAclExtensions]::SetAccessControl($di, $d) }; "
                "$f = if ($isDesktop) { [System.IO.File]::GetAccessControl($fi.FullName, $sec) } "
                "else { [System.IO.FileSystemAclExtensions]::GetAccessControl($fi, $sec) }; "
                "$f.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule("
                "$authUsers, [System.Security.AccessControl.FileSystemRights]::Read, "
                "[System.Security.AccessControl.AccessControlType]::Allow))); "
                "if ($isDesktop) { [System.IO.File]::SetAccessControl($fi.FullName, $f) } "
                "else { [System.IO.FileSystemAclExtensions]::SetAccessControl($fi, $f) }"
            )
            inject_res = subprocess.run(
                [ps, "-NoProfile", "-NonInteractive", "-Command", inject_stale_ace],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(inject_res.returncode, 0, f"[{ps}] Failed to inject stale ACE:\n{inject_res.stderr}")

            # Third run with -Force must succeed AND strip the injected Authenticated Users ACE.
            third = subprocess.run(base_cmd + ["-Force"], capture_output=True, text=True, check=False)
            self.assertEqual(third.returncode, 0, f"[{ps}] init-pki.ps1 -Force failed:\n{third.stdout}\n{third.stderr}")
            post_force_acl = subprocess.run(
                [ps, "-NoProfile", "-NonInteractive", "-Command", acl_check],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                post_force_acl.returncode,
                0,
                f"[{ps}] Stale explicit ACE survived -Force:\n{post_force_acl.stdout}\n{post_force_acl.stderr}",
            )

    def test_init_pki_end_to_end_with_compiled_pylorosctl(self) -> None:
        if PYLOROSCTL_PATH is None or sys.platform != "win32":
            self.skipTest("End-to-end Windows init-pki.ps1 check requires Windows and --pylorosctl")

        for ps in windows_powershell_shells():
            with self.subTest(shell=ps):
                self._run_end_to_end_for_shell(ps)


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
