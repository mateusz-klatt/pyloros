#!/usr/bin/env python3
"""Validate hardened deployment templates (systemd, config, PAM, notices)."""

import argparse
import configparser
import csv
import datetime
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile
import unittest


REPO_ROOT = Path(__file__).resolve().parent.parent
PYLOROSCTL_PATH: Path | None = None

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

COMMON_SYSTEMD_HARDENING = {
    "UMask": "0077",
    "KillSignal": "SIGTERM",
    "NoNewPrivileges": "yes",
    "CapabilityBoundingSet": "",
    "AmbientCapabilities": "",
    "ProtectSystem": "strict",
    "ProtectHome": "yes",
    "PrivateTmp": "yes",
    "PrivateDevices": "yes",
    "ProtectKernelTunables": "yes",
    "ProtectKernelModules": "yes",
    "ProtectKernelLogs": "yes",
    "ProtectControlGroups": "yes",
    "ProtectClock": "yes",
    "ProtectHostname": "yes",
    "RestrictNamespaces": "yes",
    "RestrictRealtime": "yes",
    "RestrictSUIDSGID": "yes",
    "LockPersonality": "yes",
    "MemoryDenyWriteExecute": "yes",
    "SystemCallArchitectures": "native",
    "SystemCallFilter": "@system-service",
}

PROXY_ALLOWED_KEYS = {
    "listen_host",
    "listen_port",
    "expected_host_header",
    "reader",
    "ca_cert",
    "server_cert",
    "server_key",
    "allow_client",
    "max_connections",
    "handshake_timeout_ms",
    "request_timeout_ms",
    "poll_slice_ms",
}

CLIENT_ALLOWED_KEYS = {
    "connect_host",
    "port",
    "server_dns_name",
    "host_header",
    "ca_cert",
    "client_cert",
    "client_key",
    "timeout_ms",
}


def parse_kv_config(path: Path) -> list[tuple[str, str]]:
    entries: list[tuple[str, str]] = []
    for line_no, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if "=" not in stripped:
            raise AssertionError(f"{path}:{line_no} missing '=' separator")
        key, value = (part.strip() for part in stripped.split("=", maxsplit=1))
        if not key or not value:
            raise AssertionError(f"{path}:{line_no} empty key or value")
        entries.append((key, value))
    return entries


def parse_systemd_unit(path: Path) -> configparser.ConfigParser:
    parser = configparser.ConfigParser(interpolation=None, strict=True)
    parser.optionxform = str  # preserve systemd key case
    parser.read(path, encoding="utf-8")
    return parser


def parse_pam_lines(path: Path) -> list[str]:
    return [
        line.strip()
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]


class DeploymentTemplatesTest(unittest.TestCase):
    def test_proxy_and_remote_config_examples_are_valid_and_consistent(self) -> None:
        proxy_path = REPO_ROOT / "examples/config/proxy.conf.example"
        remote_path = REPO_ROOT / "examples/config/remote.conf.example"

        proxy_entries = parse_kv_config(proxy_path)
        remote_entries = parse_kv_config(remote_path)

        proxy_map: dict[str, str] = {}
        allow_clients: list[str] = []
        for key, value in proxy_entries:
            self.assertIn(key, PROXY_ALLOWED_KEYS)
            if key == "allow_client":
                allow_clients.append(value)
            else:
                self.assertNotIn(key, proxy_map, f"Duplicate key {key} in {proxy_path}")
                proxy_map[key] = value

        self.assertEqual(proxy_map["listen_host"], "127.0.0.1")
        listen_port = int(proxy_map["listen_port"])
        self.assertTrue(1 <= listen_port <= 65535)
        self.assertTrue(1 <= int(proxy_map["max_connections"]) <= 64)
        self.assertTrue(100 <= int(proxy_map["handshake_timeout_ms"]) <= 60000)
        self.assertTrue(100 <= int(proxy_map["request_timeout_ms"]) <= 60000)
        self.assertTrue(10 <= int(proxy_map["poll_slice_ms"]) <= 5000)
        self.assertEqual(proxy_map["ca_cert"], "/etc/pyloros/ca.pem")
        self.assertEqual(proxy_map["server_cert"], "/etc/pyloros/server.pem")
        self.assertEqual(proxy_map["server_key"], "/etc/pyloros/server.key")
        self.assertGreaterEqual(len(allow_clients), 1)
        for entry in allow_clients:
            parts = entry.split()
            self.assertEqual(len(parts), 2)
            self.assertRegex(parts[0], HEX64_RE)

        remote_map: dict[str, str] = {}
        for key, value in remote_entries:
            self.assertIn(key, CLIENT_ALLOWED_KEYS)
            self.assertNotIn(key, remote_map, f"Duplicate key {key} in {remote_path}")
            remote_map[key] = value

        remote_port = int(remote_map["port"])
        self.assertEqual(remote_port, listen_port)
        self.assertTrue(100 <= int(remote_map["timeout_ms"]) <= 60000)
        self.assertGreater(
            int(remote_map["timeout_ms"]),
            int(proxy_map["handshake_timeout_ms"]) + int(proxy_map["request_timeout_ms"]),
            "Client deadline must outlast the proxy handshake and request deadlines",
        )
        self.assertEqual(
            remote_map["host_header"],
            f"{remote_map['server_dns_name']}:{remote_port}",
        )
        self.assertEqual(remote_map["host_header"], proxy_map["expected_host_header"])
        self.assertEqual(remote_map["ca_cert"], "/etc/pyloros/remote/ca.pem")
        self.assertEqual(remote_map["client_cert"], "/etc/pyloros/remote/client.pem")
        self.assertEqual(remote_map["client_key"], "/etc/pyloros/remote/client.key")

    def test_systemd_units_enforce_hardening_and_matching_paths(self) -> None:
        proxy_unit = parse_systemd_unit(REPO_ROOT / "examples/systemd/pyloros-proxy.service")
        deadline_unit = parse_systemd_unit(REPO_ROOT / "examples/systemd/pyloros-deadline.service")

        for name, unit in (("proxy", proxy_unit), ("deadline", deadline_unit)):
            self.assertEqual(list(unit.sections()), ["Unit", "Service", "Install"], name)
            self.assertEqual(unit["Install"]["WantedBy"], "multi-user.target", name)
            service = unit["Service"]
            self.assertEqual(service["Type"], "simple", name)
            self.assertEqual(service["Restart"], "on-failure", name)
            for key, expected in COMMON_SYSTEMD_HARDENING.items():
                self.assertEqual(service.get(key), expected, f"{name}: {key}")

        proxy_svc = proxy_unit["Service"]
        self.assertEqual(proxy_svc["User"], "pyloros-proxy")
        self.assertEqual(proxy_svc["Group"], "pyloros-proxy")
        self.assertEqual(proxy_svc["RestrictAddressFamilies"], "AF_INET AF_INET6 AF_UNIX")
        self.assertEqual(
            proxy_svc["ExecStartPre"],
            "/usr/local/bin/pylorosctl serve-proxy --config /etc/pyloros/proxy.conf --check-config",
        )
        self.assertEqual(
            proxy_svc["ExecStart"],
            "/usr/local/bin/pylorosctl serve-proxy --config /etc/pyloros/proxy.conf",
        )

        deadline_svc = deadline_unit["Service"]
        self.assertEqual(deadline_svc["User"], "root")
        self.assertEqual(deadline_svc["Group"], "root")
        self.assertEqual(deadline_svc["PrivateNetwork"], "yes")
        self.assertEqual(deadline_svc["RestrictAddressFamilies"], "AF_UNIX")
        self.assertEqual(deadline_svc["RuntimeDirectory"], "pyloros")
        self.assertEqual(deadline_svc["RuntimeDirectoryMode"], "0700")
        self.assertEqual(
            deadline_svc["ExecStartPre"],
            "/usr/local/bin/pylorosctl serve-deadline --socket /run/pyloros/reader.sock --timeout-ms 15000 --check-config",
        )
        self.assertEqual(
            deadline_svc["ExecStart"],
            "/usr/local/bin/pylorosctl serve-deadline --socket /run/pyloros/reader.sock --timeout-ms 15000",
        )

    def test_pam_examples_require_second_factor_and_match_template_paths(self) -> None:
        local_lines = parse_pam_lines(REPO_ROOT / "examples/pam.d/pyloros-test")
        remote_lines = parse_pam_lines(REPO_ROOT / "examples/pam.d/pyloros-remote-test")
        supervised_lines = parse_pam_lines(REPO_ROOT / "examples/pam.d/pyloros-supervised-test")

        self.assertEqual(
            local_lines,
            [
                "auth requisite pam_unix.so",
                "auth required /usr/local/lib/pyloros/pam_pyloros.so",
            ],
        )
        self.assertEqual(
            remote_lines,
            [
                "auth requisite pam_unix.so",
                "auth required /usr/local/lib/pyloros/pam_pyloros.so remote=/etc/pyloros/remote/remote.conf",
            ],
        )
        self.assertEqual(
            supervised_lines,
            [
                "auth requisite pam_unix.so",
                "auth required /usr/local/lib/pyloros/pam_pyloros.so supervisor=/run/pyloros/reader.sock timeout_ms=15000",
            ],
        )

    def test_third_party_notices_cover_openssl_crypto_and_ssl(self) -> None:
        notices = (REPO_ROOT / "THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8")
        self.assertIn("libcrypto", notices)
        self.assertIn("libssl", notices)
        self.assertIn("Apache License 2.0", notices)


class BinaryConfigCheckTest(unittest.TestCase):
    def _generate_test_pki(self, workdir: Path) -> tuple[Path, Path, Path, Path, Path, str]:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

        now = datetime.datetime.now(datetime.timezone.utc)
        ca_key = ec.generate_private_key(ec.SECP256R1())
        ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Pyloros Example Test CA")])
        ca_cert = (
            x509.CertificateBuilder()
            .subject_name(ca_name)
            .issuer_name(ca_name)
            .public_key(ca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .sign(ca_key, hashes.SHA256())
        )

        srv_key = ec.generate_private_key(ec.SECP256R1())
        srv_cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "reader.home.internal")]))
            .issuer_name(ca_name)
            .public_key(srv_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("reader.home.internal")]), critical=False)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(ca_key, hashes.SHA256())
        )

        cli_key = ec.generate_private_key(ec.SECP256R1())
        cli_cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "workstation.home.internal")]))
            .issuer_name(ca_name)
            .public_key(cli_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
            .sign(ca_key, hashes.SHA256())
        )

        ca_path = workdir / "ca.pem"
        srv_cert_path = workdir / "server.pem"
        srv_key_path = workdir / "server.key"
        cli_cert_path = workdir / "client.pem"
        cli_key_path = workdir / "client.key"
        ca_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
        srv_cert_path.write_bytes(srv_cert.public_bytes(serialization.Encoding.PEM))
        srv_key_path.write_bytes(
            srv_key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        cli_cert_path.write_bytes(cli_cert.public_bytes(serialization.Encoding.PEM))
        cli_key_path.write_bytes(
            cli_key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        if os.name == "posix":
            ca_path.chmod(0o644)
            srv_cert_path.chmod(0o644)
            srv_key_path.chmod(0o640)
            cli_cert_path.chmod(0o600)
            cli_key_path.chmod(0o600)
        elif os.name == "nt":
            whoami = subprocess.run(
                ["whoami", "/user", "/fo", "csv", "/nh"],
                capture_output=True,
                check=True,
            )
            user_sid = next(csv.reader(whoami.stdout.decode("utf-8", errors="replace").splitlines()))[1]
            for key_file in (srv_key_path, cli_key_path):
                subprocess.run(
                    [
                        "icacls",
                        str(key_file),
                        "/inheritance:r",
                        "/grant:r",
                        "*S-1-5-18:(F)",
                        "*S-1-5-32-544:(F)",
                        f"*{user_sid}:(F)",
                    ],
                    capture_output=True,
                    check=True,
                )
        cli_fp = cli_cert.fingerprint(hashes.SHA256()).hex()
        return ca_path, srv_cert_path, srv_key_path, cli_cert_path, cli_key_path, cli_fp

    def test_compiled_binary_accepts_example_configs(self) -> None:
        if PYLOROSCTL_PATH is None:
            self.skipTest("--pylorosctl was not provided")

        self.assertTrue(PYLOROSCTL_PATH.is_file(), f"Missing binary: {PYLOROSCTL_PATH}")

        with tempfile.TemporaryDirectory(prefix="pyloros-examples-") as raw_tmp:
            tmp = Path(raw_tmp)
            ca_path, srv_cert_path, srv_key_path, cli_cert_path, cli_key_path, cli_fp = (
                self._generate_test_pki(tmp)
            )
            template = (REPO_ROOT / "examples/config/proxy.conf.example").read_text(encoding="utf-8")
            rendered = (
                template.replace("/etc/pyloros/ca.pem", str(ca_path))
                .replace("/etc/pyloros/server.pem", str(srv_cert_path))
                .replace("/etc/pyloros/server.key", str(srv_key_path))
                .replace(
                    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                    cli_fp,
                )
            )
            proxy_conf = tmp / "proxy.conf"
            proxy_conf.write_text(rendered, encoding="utf-8")
            if os.name == "posix":
                proxy_conf.chmod(0o640)

            proxy_run = subprocess.run(
                [str(PYLOROSCTL_PATH), "serve-proxy", "--config", str(proxy_conf), "--check-config"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proxy_run.returncode, 0, proxy_run.stderr)
            self.assertIn("Proxy configuration OK", proxy_run.stdout)

            remote_template = (REPO_ROOT / "examples/config/remote.conf.example").read_text(encoding="utf-8")
            rendered_remote = (
                remote_template.replace("/etc/pyloros/remote/ca.pem", str(ca_path))
                .replace("/etc/pyloros/remote/client.pem", str(cli_cert_path))
                .replace("/etc/pyloros/remote/client.key", str(cli_key_path))
            )
            remote_conf = tmp / "remote.conf"
            remote_conf.write_text(rendered_remote, encoding="utf-8")
            if os.name == "posix":
                remote_conf.chmod(0o600)

            remote_run = subprocess.run(
                [str(PYLOROSCTL_PATH), "remote", "check-config", "--config", str(remote_conf)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(remote_run.returncode, 0, remote_run.stderr)
            self.assertIn("Remote client configuration OK", remote_run.stdout)

            if sys.platform.startswith("linux"):
                deadline_unit = parse_systemd_unit(REPO_ROOT / "examples/systemd/pyloros-deadline.service")
                cmd = shlex.split(deadline_unit["Service"]["ExecStartPre"])
                self.assertEqual(cmd[0], "/usr/local/bin/pylorosctl")
                cmd[0] = str(PYLOROSCTL_PATH)
                cmd = [str(tmp / "reader.sock") if token == "/run/pyloros/reader.sock" else token for token in cmd]
                deadline_run = subprocess.run(cmd, capture_output=True, text=True, check=False)
                self.assertEqual(deadline_run.returncode, 0, deadline_run.stderr)
                self.assertIn("Deadline supervisor configuration OK", deadline_run.stdout)


def main(argv: list[str]) -> int:
    global PYLOROSCTL_PATH
    parser = argparse.ArgumentParser(description="Validate Pyloros deployment templates.")
    parser.add_argument("--pylorosctl", type=Path, default=None, help="Path to compiled pylorosctl executable.")
    known, remaining = parser.parse_known_args(argv)
    PYLOROSCTL_PATH = known.pylorosctl
    suite = unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])
    result = unittest.TextTestRunner(verbosity=2 if "-v" in remaining else 1).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
