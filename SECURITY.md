# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `1.0.x` | Yes |
| `< 1.0.0` (pre-releases) | No |

## Reporting a Vulnerability

Please do **not** open public GitHub issues for suspected security vulnerabilities.

Report security issues privately via **GitHub Security Advisories** (`Security` -> `Advisories` -> `Report a vulnerability` on `mateusz-klatt/pyloros`). Include:

- Affected component (`pam_pyloros.so`, `pylorosctl`, mTLS proxy, deadline supervisor, or release pipeline) and version (`pylorosctl --version`).
- Reproduction steps or proof of concept without real personal payment card data, PANs, or private keys.
- Potential security impact and any suggested mitigation.

We aim to acknowledge reports within 72 hours and coordinate disclosure once a tested fix is available.

## Security Architecture & Trust Boundaries

1. **Stateless reader proxy (`serve-proxy`) vs local verifier (`pam_pyloros.so` / `remote verify`):**
   - The reader proxy holds **no** Unix account bindings, **no** token verification keys, and makes **no** authentication decisions.
   - Each remote host authenticates to the proxy over mutual **TLS 1.3 only** (session resumption, session tickets, and early data disabled) against a private CA with **RFC 9525 exact DNS SAN matching** (`X509_CHECK_FLAG_NO_WILDCARDS | X509_CHECK_FLAG_NEVER_CHECK_SUBJECT`, no wildcards, no Subject CN fallback) and a constant-time (`CRYPTO_memcmp`) leaf-certificate SHA-256 allowlist.
   - Every authentication attempt binds a fresh 32-byte CSPRNG challenge, expected server DNS name, target account, enrolled public keys, and monotonic deadline into a single-use, atomically consumed `PendingAttempt`.
2. **Conscious Request Approval:**
   - Both the client and proxy deterministically derive a 40-bit Crockford Base32 comparison code (`XXXX-XXXX`) from the negotiated TLS 1.3 session via RFC 8446 §7.5 `SSL_export_keying_material` (`"EXPORTER-pyloros-approval-v1"`, context = full 32-byte challenge).
   - The proxy only announces a request after reserving the physical reader; contending hosts receive HTTP `409 Conflict` (`busy`) without altering the active prompt. Operator rejection (`r`/`reject`) cancels the in-flight reader wait and fails closed with HTTP `403 Forbidden` without contacting the card.
3. **Zero-secret logging & memory hygiene:**
   - `pam_pyloros.so` logs only static operational warning strings to `pam_syslog` — never account names, public keys, challenges, signatures, PANs, or card identifiers.
   - Private key PEM buffers are cleansed in place using `OPENSSL_cleanse` via RAII guards across configuration loading, PAM, diagnostics, and transport setup.
4. **Privilege & filesystem isolation:**
   - Linux account bindings live under `/etc/security/pyloros` (`root:root`, `0700` directory, `0600` regular files, opened with `O_NOFOLLOW` and verified via `fstat`). Cryptographic bindings (`PYLOROSKEYS1` / `PYLOROSPIV1`) never fall back to card UID matching.
   - POSIX config and TLS credential loaders open files with `O_RDONLY | O_NONBLOCK | O_NOCTTY | O_CLOEXEC | O_NOFOLLOW`, require regular files (`S_ISREG`), reject group/world-writable files (`0022`), and enforce strict key-file policies (`0640` for proxy server keys, `0600` for client keys).
   - Local `supervisor=` mode verifies server peer identity via `SO_PEERCRED` (`uid == 0`) before transmitting requests, validates socket directory ownership/permissions (`O_DIRECTORY | O_NOFOLLOW`), and isolates PC/SC waits and recovery probes inside forked workers with hard `SIGKILL` deadlines.

## Token Profile Security Tradeoffs

- **`piv-p256` (recommended for dedicated hardware tokens):** 256-bit challenge, SHA-256, ECDSA P-256 over slot `9E`. Deploy only on firmware unaffected by **EUCLEAK** (CVE-2024-45678 / [YSA-2024-03](https://www.yubico.com/support/security-advisories/ysa-2024-03/), e.g., YubiKey 5 firmware `>= 5.7.0`).
- **`emv-mastercard-cda` (including Walletmor) and `emv-visa-fdda`:** Constrained by the EMV contactless specification to a 32-bit Unpredictable Number (`9F37`) and legacy RSA with SHA-1 signature recovery (`src/emv_legacy_digest.cpp`), and increment the on-card transaction counter (`9F36`). Always pair EMV tokens with short single-use challenge deadlines and the account password (`auth required pam_unix.so`) as a second factor.
- **Legacy card UID (`enroll`):** A contactless UID can be cloned. Rejected in `remote=` PAM mode; use cryptographic token bindings for authentication.

## Pre-`v1.0.0` Security Audit Summary

Before cutting `v1.0.0`, the full C++20 production codebase underwent an internal security audit covering all modules added since `#21` (`ae97698`). Zero `CRITICAL` issues were found, and all `HIGH` and `MEDIUM` findings were resolved prior to release:

- **H-1 (`src/remote_transport.cpp`):** Replaced per-read socket timeout resets with monotonic end-to-end deadlines in the custom socket BIO and active-connection teardown in `RemoteReaderServer::stop()` (preventing Slowloris / trickle-byte DoS).
- **H-2 (`src/remote_config.cpp`):** Hardened POSIX file opening (`O_NOFOLLOW | O_NONBLOCK | O_NOCTTY | O_CLOEXEC`, `S_ISREG`, `0022` write-bit rejection), added `KeyFilePolicy` (`0640`/`0600`), and enforced absolute TLS paths in PAM `remote=` mode.
- **H-3 (`src/pam.cpp`, `src/deadline_supervisor.cpp`):** Enforced `SO_PEERCRED` server UID (`0`) verification immediately after `connect()` and strict socket-directory ownership/mode verification in `open_listener`.
- **M-1 (`src/remote_reader.cpp`, `src/doctor_cli.cpp`):** Enforced RFC 9525 SAN-only hostname matching (`X509_CHECK_FLAG_NEVER_CHECK_SUBJECT` / direct `NID_subject_alt_name` `GEN_DNS` inspection), eliminating OpenSSL 3.x Subject CN fallback.
- **M-2 (`src/deadline_cli.cpp`):** Isolated PC/SC recovery probes inside bounded forked workers with hard `SIGKILL` teardown (preventing parent hangs and pre-`fork` `libpcsclite` initialization).
- **M-3 (`src/presentation.cpp`):** Bounded in-memory coordinator history (`max_retained_history = 64`) and removed raw challenge retention.
- **M-4 (`src/remote_transport.cpp`):** Propagated TCP client disconnects to `PilotReader::disconnect()` so cancelled clients immediately release the reader slot.
- **M-5 (`src/deadline_cli.cpp`, `src/deadline_supervisor.cpp`):** Checked `close_range` with deterministic FD-closing fallback, switched child exit to `::_exit` under `catch (...)`, and retried `waitpid` on `EINTR`.
- **L-1 / L-2 / L-3 / I-1:** Added RAII `OPENSSL_cleanse` across all private key buffers, constant-time `CRYPTO_memcmp` allowlist scanning (enforced immediately after `SSL_accept`), `AF_UNIX` NUL-byte rejection, `max_accepts_per_step` listener bounds, `SOCK_CLOEXEC`/`FD_CLOEXEC` socket flags, and strict 3-digit HTTP status parsing.

## Release Integrity & Supply-Chain Controls

- Every GitHub Actions step in `.github/workflows/` is pinned to an immutable full commit SHA.
- Release builds execute without signing secrets; signing jobs operate strictly in the owner-approved `release` environment (Apple Developer ID + notarization for `darwin_arm64`, Certum Authenticode for `windows_amd64`, Sigstore Cosign + build provenance attestation for `checksums.txt`), followed by independent zero-secret verification jobs before draft publication.
