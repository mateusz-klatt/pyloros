<p align="center">
  <img src="assets/windows/pyloros.svg" width="96" height="96" alt="Pyloros logo" />
</p>

<h1 align="center">Pyloros</h1>

<p align="center">
  <strong>Hardware-backed contactless NFC authentication for Linux PAM and <code>sudo</code> — local or remote over stateless mTLS 1.3 with Conscious Request Approval.</strong>
</p>

<p align="center">
  Tap a <strong>YubiKey PIV</strong>, a <strong>Walletmor / Mastercard CDA</strong> implant or card, or a <strong>Visa fDDA</strong> card interchangeably on the same Linux account — verified locally on the target host with zero user state on the reader proxy.
</p>

---

## Architecture

A stateless HTTPS mTLS 1.3 reader proxy (`pylorosctl serve-proxy`) runs on the workstation attached to your USB PC/SC contactless reader (Windows, macOS, or Linux). Remote Linux hosts running `pam_pyloros.so` generate a fresh 32-byte random challenge per attempt, verify the returned hardware signature locally against `/etc/security/pyloros/<user>`, and never fall back to card UID matching.

Both ends derive an identical 40-bit Crockford Base32 comparison code (`XXXX-XXXX`) from the negotiated TLS 1.3 session (`SSL_export_keying_material`, RFC 8446 §7.5) bound to the full 32-byte challenge — so before tapping your hand or token, you see **which enrolled host** is asking and can confirm the matching code or explicitly reject the request.

```mermaid
sequenceDiagram
    autonumber
    participant User as Operator / User
    participant Linux as Remote Linux Host (sudo / pam_pyloros.so)
    participant Proxy as Stateless Reader Proxy (Windows / macOS / Linux)
    participant Token as NFC Token (YubiKey PIV / Walletmor / Visa)

    Linux->>Proxy: TLS 1.3 mTLS handshake (private CA, RFC 9525 exact DNS SAN, leaf SHA-256 allowlist)
    Linux->>Proxy: POST /v1/pyloros/challenge (32-byte CSPRNG challenge)
    Note over Linux,Proxy: Both derive identical code XXXX-XXXX via RFC 8446 §7.5 EKM + challenge_32
    Linux-->>User: PAM terminal prompt: tap token on reader [code XXXX-XXXX, TTL]
    Proxy-->>User: Console prompt: [host-alias] code XXXX-XXXX (TTL) — tap token or type 'r' to reject
    User->>Token: Consciously compares host + XXXX-XXXX, taps NFC token (or rejects -> HTTP 403)
    Proxy->>Token: Exclusive PC/SC session (auto-detects PIV P-256 -> Mastercard CDA -> Visa fDDA)
    Token-->>Proxy: Hardware signature (DER ECDSA or EMV 9F4B RSA; zero PAN/cardholder data)
    Proxy-->>Linux: HTTP 200 (X-Pyloros-Token-Kind + raw signature)
    Linux->>Linux: Atomic single-use PendingAttempt verification against /etc/security/pyloros/<user>
    Linux-->>User: PAM factor approved (paired with pam_unix.so password)
```

## Key capabilities

- **Multi-token cryptographic bindings (`PYLOROSKEYS1`):** Enroll up to 16 public keys per Unix account across **PIV ECDSA P-256** (slot `9E`), **Mastercard CDA** (including **Walletmor** implants), and **Visa qVSDC fDDA v1** — tap any enrolled token interchangeably with zero card-UID fallback.
- **Stateless mTLS 1.3 reader proxy:** Run `pylorosctl serve-proxy` natively on **Windows** (WinSCard), **macOS** (PCSC.framework), or **Linux** (`pcscd`). The proxy holds no account bindings or token verification keys and makes no authentication decisions.
- **Conscious Request Approval:** Before tapping, both the PAM/CLI terminal and `serve-proxy` show the authenticated host identity, an identical TLS 1.3-bound comparison code (`XXXX-XXXX`), and remaining TTL. Press `r` + Enter on the proxy console to fail-closed with HTTP `403 Forbidden` (zero card calls); concurrent requests from another host receive `409 Conflict` (`busy`) without disturbing the active slot.
- **Built-in cross-platform PKI & diagnostics:** Bootstrap EC P-256 private CAs and exact-SAN mTLS certificates natively with `pylorosctl pki` (zero WSL or external `openssl` CLI required), validate deployments offline with `pylorosctl doctor` and `pylorosctl remote check-config`, and verify live remote mTLS handshakes from user space with `pylorosctl remote verify`.
- **Hardened local & supervised Linux-PAM:** Supports direct local readers (`PilotReader` fresh-presentation enforcement), root-only isolated `serve-deadline` Unix-socket supervisor mode (`SO_PEERCRED` peer UID verification + forked `SIGKILL` recovery probes), atomic `list-keys` / `revoke-key`, hardened `examples/systemd/` units, and native `examples/windows/` PowerShell deployment kits.
- **Strict verification & signed releases:** 100% GCC line coverage + 100% Clang/LLVM line and branch coverage on Linux, Windows, and macOS; 0 compiler warnings; 0 SonarQube Cloud findings or hotspots; reproducible release archives signed with **Sigstore Cosign**, **Apple Developer ID** notarization (`darwin_arm64`), and **Certum Authenticode** (`windows_amd64`).

## Supported contactless token profiles

| Profile (`enroll-key` kind) | Hardware examples | Cryptographic primitive | Challenge binding | Notes |
| --- | --- | --- | --- | --- |
| `piv-p256` | YubiKey 5 (slot `9E`), PIV tokens | ECDSA P-256 + SHA-256 | Full 32-byte CSPRNG challenge (`"Pyloros PIV authentication v1\0" \|\| challenge_32`) | Preferred for dedicated tokens. Use YubiKey firmware `>= 5.7.0` (unaffected by EUCLEAK CVE-2024-45678 / [YSA-2024-03](https://www.yubico.com/support/security-advisories/ysa-2024-03/)). |
| `emv-mastercard-cda` | Walletmor implant, Mastercard contactless cards | EMV CDA RSA (`>= 1024`-bit) + SHA-1 recovery | Deterministic 4-byte UN (`SHA-256("Pyloros EMV authentication v1\0" \|\| challenge_32)[0..4]`) | Zero-amount local CDA `GENERATE AC`; increments on-card `9F36` counter; no CA keys required on proxy. Always pair with `pam_unix.so` password (2FA). |
| `emv-visa-fdda` | Visa qVSDC contactless cards | EMV fDDA v1 RSA (`>= 1024`-bit) + SHA-1 recovery | Deterministic 4-byte UN + tag `9F69` Card Auth Data | Zero-amount local exchange; no CA keys required on proxy. Always pair with `pam_unix.so` password (2FA). |

> Legacy card UID bindings (`enroll`) remain supported only for local non-cryptographic tests and are rejected in `remote=` PAM mode. Cryptographic accounts never fall back to UID matching.

## Quickstart: remote Linux `sudo` via Windows, macOS, or Linux reader proxy

> **Windows users:** Use the turnkey PowerShell kit in [`examples/windows/`](examples/windows/README.md) (`init-pki.ps1`, `install-firewall.ps1`, `export-token-keys.ps1`, `run-proxy.ps1`) — zero WSL and zero external `openssl` CLI required.

### 1. Bootstrap a private mTLS 1.3 PKI (cross-platform)

```sh
pylorosctl pki init-ca --out-dir ./pki
pylorosctl pki issue-server --ca-cert ./pki/ca.pem --ca-key ./pki/ca.key \
  --dns reader.home.internal --out-cert ./pki/server.pem --out-key ./pki/server.key
pylorosctl pki issue-client --ca-cert ./pki/ca.pem --ca-key ./pki/ca.key \
  --name workstation.home.internal --out-cert ./pki/client.pem --out-key ./pki/client.key
```

`issue-client` prints the exact `allow_client = <64-hex-sha256> workstation.home.internal` line for `proxy.conf`. Copy **only** `ca.pem`, `client.pem`, `client.key` (`0600`), and `remote.conf` (`0600`) to `/etc/security/pyloros/` on the remote Linux host; keep `ca.key` and `server.key` private on the reader host.

### 2. Export public keys from your physical tokens (read-only)

```sh
# YubiKey PIV slot 9E
pylorosctl piv export-key --print-kind > piv-p256.pem

# Mastercard CDA / Walletmor implant or Visa fDDA (auto-detects kind on stderr)
pylorosctl emv export-key --print-kind > card.pem
```

### 3. Enroll & manage keys on the remote Linux host

```sh
sudo install -d -o root -g root -m 0700 /etc/security/pyloros
sudo pylorosctl enroll-key "$(id -un)" piv-p256 piv-p256.pem --offline
sudo pylorosctl enroll-key "$(id -un)" emv-mastercard-cda card.pem --add --offline

# Inspect or atomically revoke individual keys (or --all)
sudo pylorosctl list-keys "$(id -un)"
sudo pylorosctl revoke-key "$(id -un)" sha256:<8+-hex-prefix>
```

### 4. Validate offline & test end-to-end before touching PAM

Start from [`examples/config/proxy.conf.example`](examples/config/proxy.conf.example) and [`examples/config/remote.conf.example`](examples/config/remote.conf.example) (and hardened [`examples/systemd/`](examples/systemd/pyloros-proxy.service) units on Linux):

```sh
# On the reader host: validate config, CA chain, EKU, DNS SAN, key permissions, and PC/SC reader
pylorosctl doctor --proxy-config /etc/pyloros/proxy.conf
pylorosctl serve-proxy --config /etc/pyloros/proxy.conf

# On the remote Linux host: validate remote.conf and perform a live mTLS 1.3 tap test
# (Point at a user-owned staging copy for unprivileged testing, or test the root-owned
#  /etc/security/pyloros/remote.conf used by examples/pam.d/pyloros-remote-test.)
sudo pylorosctl doctor --remote-config /etc/security/pyloros/remote.conf
sudo pylorosctl remote check-config --config /etc/security/pyloros/remote.conf
sudo pylorosctl remote verify --config /etc/security/pyloros/remote.conf --key piv-p256:piv-p256.pem
```

Confirm that the host alias and `XXXX-XXXX` comparison code match on both terminals, then tap your token (or type `r` + Enter on the proxy console to verify explicit rejection returns HTTP `403`).

### 5. Enable on a dedicated test PAM service (always 2FA with `pam_unix.so`)

```sh
sudo install -o root -g root -m 0644 examples/pam.d/pyloros-remote-test /etc/pam.d/pyloros-remote-test
sudo pamtester pyloros-remote-test "$(id -un)" authenticate
```

See [`examples/pam.d/pyloros-remote-test`](examples/pam.d/pyloros-remote-test) and [`docs/remote-reader.md`](docs/remote-reader.md) for full details.

## Local Linux-PAM & bounded-wait supervisor mode (`serve-deadline`)

When the NFC reader is attached directly to the Linux host, you can use either direct local PAM (`examples/pam.d/pyloros-test`) or the hardened root-only supervisor daemon (`examples/pam.d/pyloros-supervised-test` + `examples/systemd/pyloros-deadline.service`), which isolates PC/SC card waits and recovery probes inside forked workers with hard `SIGKILL` deadlines and verifies server identity via `SO_PEERCRED`:

```sh
sudo pylorosctl serve-deadline --socket /run/pyloros/deadline.sock --timeout-ms 15000
sudo pamtester pyloros-supervised-test "$(id -un)" authenticate
```

With multiple PC/SC readers, pass the exact slot name from `pylorosctl readers` to `--reader`, or wrap `reader=...` in PAM brackets (`[reader=ACS ACR1252 Dual Reader [ACR1252 Dual Reader PICC\] 00 00]`). See [`docs/pcsc-deadline.md`](docs/pcsc-deadline.md), [`docs/pam-binding-access.md`](docs/pam-binding-access.md), and the [Linux-PAM configuration manual](https://man7.org/linux/man-pages/man5/pam.conf.5.html).

On Linux hosts with `pcsc-lite` and polkit, PC/SC status `0x8010006a` indicates denied access; see the [pcsc-lite polkit policy](https://github.com/LudovicRousseau/PCSC/blob/master/doc/org.debian.pcsc-lite.policy). For random-UID Type A cards during legacy UID enrollment, see [ACS reader API §5.2.2.2](https://www.acs.com.hk/download-manual/7131/API-ACR1252U-CN-1.16.pdf#page=25) and [NXP AN10927 §2.1.1](https://www.nxp.com/docs/en/application-note/AN10927.pdf#page=5).

## CLI reference

| Command | Platform | Purpose |
| --- | --- | --- |
| `pylorosctl --version` / `-V` | All | Print compiled semantic version |
| `pylorosctl readers` / `uid` | All | List PC/SC readers and run redacted contactless UID diagnostic |
| `pylorosctl doctor [--proxy-config ...] [--remote-config ...] [--reader ...]` | All | Offline check of PC/SC reader, TLS key permissions, CA chain, expiry, EKU, and exact DNS SAN |
| `pylorosctl pki init-ca \| issue-server \| issue-client \| fingerprint` | All | Native EC P-256 private CA & mTLS certificate generation and SHA-256 fingerprinting |
| `pylorosctl piv export-key` | All | Export PIV slot `9E` P-256 public key PEM (read-only) |
| `pylorosctl emv export-key \| challenge \| prove \| verify` | All | Export EMV ICC RSA public key (`--print-kind`) and run offline EMV challenge/verify |
| `pylorosctl serve-proxy --config <proxy.conf> [--check-config]` | All | Stateless HTTPS mTLS 1.3 reader proxy with Conscious Request Approval and console Reject (`r`/`q`) |
| `pylorosctl remote check-config \| verify` | All | Validate `remote.conf` offline or run live end-to-end mTLS 1.3 proof verification without PAM/root |
| `pylorosctl enroll-key \| enroll-piv \| enroll` | Linux | Atomically enroll cryptographic token keys (`--add`, `--offline`) or legacy UID bindings |
| `pylorosctl list-keys <user>` / `revoke-key <user> (<prefix> \| --all)` | Linux | List canonical SHA-256 key fingerprints and atomically revoke one or all bindings |
| `pylorosctl serve-deadline --socket <path>` | Linux | Root-only isolated PC/SC deadline supervisor for `pam_pyloros.so supervisor=` |

Exit status `0` = success, `1` = operational/verification error, `2` = invalid arguments/usage.

## Official signed releases

Official release archives are published for `linux_amd64`, `linux_arm64`, `darwin_arm64` (Apple Developer ID signed & notarized), and `windows_amd64` (Certum Authenticode signed with embedded `Π`+NFC icon and `VS_VERSION_INFO`), accompanied by `checksums.txt` and a Sigstore Cosign bundle (`checksums.txt.sigstore.json`).

Verify the manifest signature before extracting any archive:

```sh
cosign verify-blob \
  --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/mateusz-klatt/pyloros/\.github/workflows/release\.yml@refs/heads/master$' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  checksums.txt
sha256sum --check --strict --ignore-missing checksums.txt
```

See [`docs/release.md`](docs/release.md) for platform signature verification (`codesign`/`spctl` on macOS, `Get-AuthenticodeSignature` on Windows, and GitHub build-provenance attestation).

## Build and test from source

### Ubuntu Linux

```sh
sudo apt install build-essential cmake pkg-config libpcsclite-dev libpam0g-dev libpam-modules libssl-dev
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

Pass `-DPYLOROS_BUILD_PAM=OFF` to build `pylorosctl` on Linux without PAM development headers.

### Windows (Visual Studio 2022 + OpenSSL 3/4)

```powershell
cmake -S . -B build -G "Visual Studio 17 2022" -A x64 "-DOPENSSL_ROOT_DIR=$env:ProgramFiles/OpenSSL"
cmake --build build --config Release --parallel
ctest --test-dir build -C Release --output-on-failure
```

### macOS (Xcode Command Line Tools + Homebrew OpenSSL 3/4)

```sh
brew install openssl@3
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release "-DOPENSSL_ROOT_DIR=$(brew --prefix openssl@3)"
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

All CTest suites run as an unprivileged user without physical readers or host PAM changes. CI enforces **100% GCC line coverage**, **100% Clang/LLVM source line and branch coverage** across Linux, Windows, and macOS, **0 compiler warnings**, and **0 SonarQube Cloud findings or unreviewed security hotspots**.

## Documentation & security

- [Security Policy & Pre-1.0.0 Audit Summary](SECURITY.md)
- [Changelog](CHANGELOG.md)
- [Remote Reader Protocol & Architecture](docs/remote-reader.md)
- [Native Windows Reader Proxy Guide](examples/windows/README.md)
- [Dedicated NFC PIV Token Verification](docs/piv-verification.md)
- [Card Presentation & Freshness Model](docs/card-presentation.md)
- [Linux-PAM Deadline Supervisor](docs/pcsc-deadline.md)
- [PAM Binding-Store Access Model](docs/pam-binding-access.md)
- [Signed Release Pipeline & Verification](docs/release.md)
- [Third-Party Notices](THIRD_PARTY_NOTICES.md)

## Roadmap (`v1.1+`)

- **Pyloros Desktop:** Native C++ / Qt 6 / QML system-tray companion app (Windows, Linux, macOS) using the `Π`+NFC icon and the `ApprovalController` conscious-approval prompt with one-click Approve/Reject notifications.
- **Interactive CSR host pairing & key rotation:** Zero-key-transfer host onboarding (`pki create-csr` / `pki sign-csr`) and seamless allowlist rotation.
- **Reversible PAM management:** `pylorosctl pam enable/disable` with transactional backup and rollback.

## License

Apache License 2.0 — see [`LICENSE`](LICENSE), [`NOTICE`](NOTICE), and [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
