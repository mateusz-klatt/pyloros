# Changelog

All notable changes to Pyloros are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-14

### Added
- **Unified multi-token NFC authentication (`pyloros_token`, `PYLOROSKEYS1`):**
  - Interchangeable cryptographic challenge authentication for **PIV ECDSA P-256** (slot `9E`), **Mastercard CDA** (including **Walletmor** implants, CA-free at signing time), and **Visa qVSDC fDDA v1** (CA-free at signing time).
  - Multi-key account binding store (`/etc/security/pyloros/<user>`, up to 16 keys per account) via `pylorosctl enroll-key [--add] [--offline]`, `pylorosctl list-keys`, and atomic `pylorosctl revoke-key (<sha256-prefix> | --all)`.
  - Read-only public-key extraction via `pylorosctl piv export-key` (`5FC101` + Yubico `GET METADATA`) and `pylorosctl emv export-key --print-kind [--ca-key]`.
- **Stateless cross-platform HTTPS mTLS 1.3 reader proxy (`serve-proxy` & `pam_pyloros.so remote=`):**
  - Cross-platform C++20 TLS 1.3 transport (POSIX + Winsock2, OpenSSL 3.x & 4.x portable) with private CA verification, strict RFC 9525 exact DNS SAN matching (no wildcards, no CN fallback), constant-time leaf SHA-256 `ClientAllowlist`, and single-use `PendingAttempt` local verification.
  - Physically verified end-to-end across Windows native WinSCard (`ACR1252U`) and Linux PAM (`sudo` / `pamtester`) with YubiKey PIV `9E`, Walletmor Mastercard CDA, Visa fDDA, and negative rejection of unenrolled tokens.
- **Conscious Request Approval:**
  - Deterministic 40-bit Crockford Base32 comparison codes (`XXXX-XXXX`) derived on both client and proxy via RFC 8446 §7.5 `SSL_export_keying_material` (`"EXPORTER-pyloros-approval-v1"` + full 32-byte challenge) without breaking protocol v1.
  - Live `[host-alias] code XXXX-XXXX (<N>s)` prompts in `serve-proxy` (with cross-platform `r`/`reject` -> HTTP `403 Forbidden` and `q`/`quit` controls), `pylorosctl remote verify`, and `pam_pyloros.so` (`PAM_TEXT_INFO` respecting `PAM_SILENT` and zero-secret `pam_syslog`), plus `409 Conflict` (`busy`) isolation for concurrent hosts.
- **Built-in PKI, diagnostics, and remote testing CLI:**
  - `pylorosctl pki init-ca | issue-server | issue-client | fingerprint` (native EC P-256 X.509v3 generation with POSIX `O_NOFOLLOW` + `0600` key permissions; zero external `openssl` CLI or WSL required).
  - `pylorosctl doctor` (offline checks for PC/SC reader, TLS key file permissions, CA chain, certificate validity/expiry windows, EKU, exact DNS SAN, and remote `host_header` consistency).
  - `pylorosctl remote check-config` and `pylorosctl remote verify` (unprivileged end-to-end mTLS 1.3 tap test), plus `pylorosctl --version` / `-V`.
- **Local Linux-PAM freshness & bounded-wait supervisor:**
  - `PilotReader` fresh-presentation enforcement in local `pam_pyloros.so` and root-only `pylorosctl serve-deadline` Unix-socket supervisor (`pam_pyloros.so supervisor=`) with isolated forked workers and hard `SIGKILL` deadlines.
- **Deployment kits & verifiable signed release pipeline:**
  - Hardened `examples/systemd/` units (`pyloros-proxy.service`, `pyloros-deadline.service`), `examples/config/` templates, `examples/pam.d/` 2FA service files, and native `examples/windows/` PowerShell deployment scripts (`init-pki.ps1` with locale-independent SID `icacls` ACLs, `export-token-keys.ps1`, `install/uninstall-firewall.ps1`, `run-proxy.ps1`) validated in CI.
  - Embedded Windows application icon (`Π`+NFC, `assets/windows/pyloros.{svg,ico}`) and `VS_VERSION_INFO` resources verified after Certum signing.
  - Multi-architecture signed release workflow (`linux_amd64`, `linux_arm64`, notarized `darwin_arm64`, Certum-signed `windows_amd64`, Sigstore Cosign `checksums.txt` + build provenance).

### Security
- Completed full pre-`1.0.0` security audit resolving all 3 `HIGH`, 5 `MEDIUM`, and 3 `LOW` findings (`SECURITY.md`): monotonic socket-BIO deadlines and active socket shutdown against Slowloris DoS, POSIX `O_NOFOLLOW` + `S_ISREG` + `KeyFilePolicy` (`0640`/`0600`) + absolute PAM paths, `SO_PEERCRED` server UID verification and socket-directory validation on `supervisor=`, RFC 9525 `NEVER_CHECK_SUBJECT`, forked `SIGKILL` recovery probes, bounded presentation history without raw challenges, TCP disconnect slot cancellation, `close_range` fallback + `::_exit` + `EINTR`-safe `waitpid`, RAII `OPENSSL_cleanse`, constant-time `CRYPTO_memcmp` allowlist lookup right after `SSL_accept`, `AF_UNIX` NUL-byte rejection, `max_accepts_per_step` listener bounds, and `SOCK_CLOEXEC`/`FD_CLOEXEC` socket flags.
