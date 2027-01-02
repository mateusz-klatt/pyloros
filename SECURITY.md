# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `1.5.x` | Yes |
| `< 1.5.0` | No |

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
   - Each remote host authenticates to the proxy over mutual **TLS 1.3 only** (session resumption, session tickets, and early data disabled) against a private CA, and the client accepts the proxy only if a DNS subject alternative name equals the configured `server_dns_name` (`X509_CHECK_FLAG_NO_WILDCARDS | X509_CHECK_FLAG_NEVER_CHECK_SUBJECT`: no wildcards, no Subject CN fallback; names with a leading dot are rejected when the configuration is loaded). The proxy checks the client's leaf certificate SHA-256 against its allowlist with `CRYPTO_memcmp` after the handshake.
   - A single-use `PendingAttempt` holds a fresh 32-byte random nonce, expected server DNS name, target account, enrolled public keys and monotonic deadline. Verification consumes the attempt atomically.
   - **Remote PAM in 1.5.0 requires [protocol 4](docs/operation-binding.md).** The client sends the nonce, the profiles enrolled for the account and a canonical description over mTLS. The proxy and client independently bind the same description to the nonce. The resulting challenge drives the comparison code and token proof. The client requires one version 4 reservation before a version 4 proof and verifies it locally. It never retries with an older protocol.
2. **Conscious Request Approval:**
   - Both the client and proxy derive a 40-bit Crockford Base32 comparison code (`XXXX-XXXX`) from the negotiated TLS 1.3 session via RFC 8446 §7.5 `SSL_export_keying_material` (`"EXPORTER-pyloros-approval-v1"`, context = full 32-byte challenge).
   - The proxy announces a request on its console only after reserving the physical reader, and tells the client with an interim `102 Processing` response. The client shows the code and the reader's DNS name only after that response. A busy reader (`409 Conflict`), rejection or timeout before reservation produces no tap prompt. Remote PAM fails closed if there is no PAM conversation function or the conversation reports an error; it cannot detect an application that queues or drops the message. The client sees the reader's DNS name, not the alias the proxy shows for the client.
   - For protocol 4 the proxy shows the PAM service, account and any requester and terminal supplied by the PAM application. Tray checks the digest of the displayed fields before showing the window and again before acknowledging it. In JSONL mode the proxy requires a matching digest before accepting a tap. Verify the host and operation as well as both codes.
   - Operator rejection (`r`/`reject`) applies to the request whose code is on the console and fails closed with HTTP `403 Forbidden`. A rejection typed while the request is on the console always ends it with `403`: if no token was tapped yet, the card is never contacted; if it was, the card may have been used, but the signature is discarded.
3. **Zero-secret logging & memory hygiene:**
   - `pam_pyloros.so` logs only static operational warning strings to `pam_syslog` — never account names, public keys, challenges, signatures, PANs, or card identifiers.
   - The reader host sees the operation fields in the console prompt or the JSONL `requested` event. Protect console output and pipes accordingly. Tray omits the fields from Recent Activity.
   - Private key PEM buffers are cleansed with `OPENSSL_cleanse` after configuration loading, PAM, diagnostics, PKI generation, and transport setup. Copies made inside OpenSSL and the C library are outside this guarantee.
4. **Privilege & filesystem isolation:**
   - Linux account bindings live under `/etc/security/pyloros` (`root:root`, `0700` directory, `0600` regular files, opened with `O_NOFOLLOW` and verified via `fstat`). Cryptographic bindings (`PYLOROSKEYS1` / `PYLOROSPIV1`) never fall back to card UID matching. Remote client credentials live separately under `/etc/pyloros/remote/` (`0700` directory, `0600` files).
   - POSIX config and TLS credential loaders open files with `O_RDONLY | O_NONBLOCK | O_NOCTTY | O_CLOEXEC | O_NOFOLLOW`, require regular files (`S_ISREG`) owned by root or the current user, reject group/world-writable files (`0022`), reject encrypted private keys without prompting, and apply the same key-file policy in every command (`0640` for proxy server keys, `0600` for client keys). Parent directories are not checked: keep them root-owned and not writable by other users.
   - On Windows, `pylorosctl pki` creates private keys with protected NTFS ACLs, and every configuration and TLS credential loader (`serve-proxy`, `remote`, and `doctor`) checks each configuration, CA anchor, certificate and private key file at read time, the counterpart of the POSIX checks. Each file is opened once with `FILE_FLAG_OPEN_REPARSE_POINT` and without `FILE_SHARE_WRITE`; ownership, the DACL and the file type are checked on that handle and the bytes are read from it. Loaders reject reparse points, non-regular files, owners other than the current user (the process token's user, also for a service account), `SYSTEM`, and `Administrators`, null DACLs, unsupported ACE types (closed set: only `ACCESS_ALLOWED` and `ACCESS_DENIED`), and write, append, delete, `WRITE_DAC`, or `WRITE_OWNER` rights for any other account. A private key additionally must not be readable by any other account; configuration, CA and certificate files may be. Only ACEs that apply to the file count: inherit-only entries and the right to create files in the parent directory do not. An `OWNER RIGHTS` (`S-1-3-4`) entry stands for the file's owner and is accepted only when that owner is trusted. Group memberships of the process token are not trusted. While a file is being read no other process can write to it, and a read fails while another process holds the file open for writing. Like POSIX `O_NOFOLLOW`, `FILE_FLAG_OPEN_REPARSE_POINT` protects only the final path component; parent directory junctions and parent directory ACLs are not checked. Keep the configuration and key directories restricted to the proxy account, `SYSTEM`, and `Administrators` (see [`examples/windows/README.md`](examples/windows/README.md)).
   - Local `supervisor=` mode verifies server peer identity via `SO_PEERCRED` (`uid == 0`) before transmitting requests, validates socket directory ownership/permissions (`O_DIRECTORY | O_NOFOLLOW`), and isolates PC/SC waits and recovery probes inside forked workers with hard `SIGKILL` deadlines.

5. **Windows Hello approval (optional, off by default):**
   - Linux keeps the public key that was enrolled for the account and verifies the signature itself, as it does for a card. The reader host makes no decision.
   - The signed challenge depends on the operation, a fresh nonce and the TLS connection. A signature for one request is useless for another request, account or connection.
   - PAM reads 37 bytes of authenticator data and one signature, and nothing else that Windows returns. Only the enrollment tool reads the registration data.
   - A card never stands in for Hello, and Hello never stands in for a card. The Linux host chooses the method before it connects, and a refused request ends there.
   - See [the design](docs/hello-approval.md) and [the guide](docs/windows-hello.md).

## Known limitations

- **[Upgrade the reader host first](docs/remote-reader.md#upgrading-remote-pam-to-protocol-4).** Remote PAM in 1.4.0 uses protocol 2. A 1.4.0 proxy or a desktop view without `--jsonl-events 3` refuses the new module before reservation. Confirm the new reader display works before changing the PAM clients. The SDKs and `remote verify` remain on protocol 3.
- **The client supplies the PAM fields.** A compromised client or a PAM application can misstate them. The host alias comes from the proxy allowlist. For `sudo`, approval covers authentication of the invoking account by default. It neither binds the command nor names the target account. A cached `sudo` timestamp may cover later commands without another tap.
- **The reader host is trusted.** A compromised reader host can use any token presented to it for any host on its allowlist, and can collect EMV signatures. The comparison code does not protect against this, because the reader host computes it. A PIV key in slot `9E` signs without a PIN or touch. Treat the reader host like the token itself, and do not present a payment card to a reader on a computer you do not control. Keep `ca.key` off the reader host after issuing certificates. Clients trust the CA, not one server certificate, so a stolen `server.key` works until its certificate expires: if you suspect the reader host was compromised, create a new CA and new certificates for every host. EMV keys cannot be replaced.
- **EMV proofs bind only 4 bytes of the challenge.** This 32-bit limit also applies to the operation in protocol 4. Pair EMV with the account password. The EMV Unpredictable Number is 32 bits, and for Mastercard CDA the transaction-data hash is not checked. Any earlier signature from the same card with a matching 4-byte value verifies again, including one captured elsewhere (a compromised reader host, another terminal). An attacker holding N such signatures succeeds with probability N/2^32 per attempt, without a tap and without expiry. An implant's key cannot be replaced, and `pam_pyloros.so` does not count failed attempts. Short challenge deadlines do not prevent this. **Use `piv-p256` in remote mode**, and if you enroll EMV tokens, add a lockout that counts failed taps. A simple `pam_faillock` line after the module also counts successful taps as failures; a tested recipe or a counter in the module is planned after 1.0.
- **Pre-authentication connection limit.** Before a client certificate is checked, `serve-proxy` allows 2 connections per IPv4 address or per IPv6 /64 (fixed), and the TLS handshake must finish within `handshake_timeout_ms` (5000 ms by default). All hosts in one IPv6 /64, including all link-local addresses on a segment, share that limit. It limits resources; it is not access control. A host on the same network segment can still block remote logins, so restrict the listening port with a firewall to the hosts that need it.
- **A Windows Hello key is always available on the reader host.** A card is at the reader for a second. With Hello, every program in the same Windows session can ask for a gesture at any moment, for any challenge. Refuse a Windows prompt that you did not start with **Approve** in the tray.
- **For Hello, the Windows account is the boundary.** Anyone who can use that account and knows the Hello PIN, or whose face or fingerprint is registered in it, can approve. Somebody who knows the PIN can also add a fingerprint. A shared computer protects less than a token in your pocket.
- **Face recognition may need no action from you.** Your decision is the click on **Approve**. Check the host, the operation and the code before it.
- **An administrator of the reader host can go around the check of the person.** Windows checks the PIN, face or fingerprint. A TPM does not change this.
- **Pyloros does not check where Windows keeps a Hello key.** Without attestation, the flags for presence and verification are statements by whoever holds the private key. Linux knows only that the enrolled key signed this request. Describe such a key as "protected by Windows Hello on this computer; hardware protection not verified".
- **Pyloros does not store the signature counter of a Hello key.** It cannot notice a copied key from a counter that goes back.
- **Direct local PAM mode has no reservation shared between processes.** Two logins at the same time compete for one tap. Use `supervisor=` where logins can run concurrently.
- **Supervisor acceptance comes before the reader reservation.** With an unplugged reader, the user sees the tap prompt and then `the reader is unavailable`.
- **The module cannot confirm the code was displayed.** Fail-closed covers only a missing or failing PAM conversation, not an application that queues or drops the message.
- **`ssh`:** with password authentication, `sshd` shows PAM messages only after login. With keyboard-interactive authentication (`KbdInteractiveAuthentication yes`, `UsePAM yes`), OpenSSH before 10.3 holds them until the next prompt or the end of authentication, so the code is not shown before the tap; OpenSSH 10.3 and newer show it at once (check `sshd -V`). Where the code is not shown, do not use the remote reader for `sshd` logins.
- **Windows: a reader of a public file can delay startup.** An account that may read a configuration, CA or certificate file can open it without sharing, and `serve-proxy` or `remote` then fails to load it until that account closes it. This affects availability only, not confidentiality or integrity.

## Token Profile Security Tradeoffs

- **`piv-p256` (recommended for dedicated hardware tokens and for remote mode):** 256-bit challenge, SHA-256, ECDSA P-256 over slot `9E`. Deploy only on firmware unaffected by **EUCLEAK** (CVE-2024-45678 / [YSA-2024-03](https://www.yubico.com/support/security-advisories/ysa-2024-03/), e.g., YubiKey 5 firmware `>= 5.7.0`).
- **`emv-mastercard-cda` (including Walletmor) and `emv-visa-fdda`:** Constrained by the EMV contactless specification to a 32-bit Unpredictable Number (`9F37`) and legacy RSA with SHA-1 signature recovery (`src/emv_legacy_digest.cpp`), and increment the on-card transaction counter (`9F36`). See [Known limitations](#known-limitations). Always pair EMV tokens with the account password (`auth requisite pam_unix.so` before the module) and a failed-attempt lockout.
- **Windows Hello (optional):** full 256-bit challenge, SHA-256, ECDSA P-256, and no card to carry. The key is always available on the reader host, so `piv-p256` on a separate token protects better. See [Known limitations](#known-limitations). Keep a card or a password as an independent way in.
- **Legacy card UID (`enroll`):** A contactless UID can be cloned. Direct local PAM accepts UID bindings only with the `allow_legacy_uid` module option; `remote=` and `supervisor=` modes reject them. Use cryptographic token bindings for authentication.

### Visa CA index 0x10

The local CLI uses the Visa public key for RID `A000000003` and index `0x10`
only in the non-payment EMV demonstration commands `emv export-key` and
`emv prove`. [Visa VSDC CA Public Keys, tables 1 and 3](https://digitalpartnerservices.visaonline.com/Document/Download/579)
restricts the 1536-bit key in payment terminals to transit fare gates.
Do not use Pyloros to authorize payments. The demo checks the certificate
chain but does not check certificate expiry or revocation. An explicit
`--ca-key` overrides the built-in lookup and must come from a trusted source.

PAM and remote verification continue to use the enrolled card public key.
The CLI checks the chain before exporting a key and verifies the challenge
signature before returning a proof. A successful export alone does not
demonstrate possession of the private key.

## Pre-`v1.0.0` Security Review Summary

Before cutting `v1.0.0`, the C++20 production codebase went through internal review covering all modules added since `#21` (`ae97698`), followed by an independent whole-code review. Zero `CRITICAL` issues were found. The `HIGH` and `MEDIUM` findings were fixed before release, except those listed under [Known limitations](#known-limitations) (EMV challenge binding, the trusted reader host, and the direct-mode reservation), which are documented instead:

- **H-1 (`src/remote_transport.cpp`):** Replaced per-read socket timeout resets with monotonic end-to-end deadlines in the custom socket BIO and active-connection teardown in `RemoteReaderServer::stop()` (mitigating Slowloris / trickle-byte DoS together with the pre-authentication limit).
- **H-2 (`src/remote_config.cpp`):** Hardened POSIX file opening (`O_NOFOLLOW | O_NONBLOCK | O_NOCTTY | O_CLOEXEC`, `S_ISREG`, owner and `0022` write-bit checks), added `KeyFilePolicy` (`0640`/`0600`) applied by every command, and enforced absolute TLS paths in PAM `remote=` mode.
- **H-3 (`src/pam.cpp`, `src/deadline_supervisor.cpp`):** Enforced `SO_PEERCRED` server UID (`0`) verification immediately after `connect()` and strict socket-directory ownership/mode verification in `open_listener`.
- **H-4 (`src/pam.cpp`):** Legacy UID bindings require the `allow_legacy_uid` option in direct local mode.
- **H-5 (`src/remote_transport.cpp`, `src/pam.cpp`):** The tap prompt appears only after the proxy confirms the reader reservation, and remote PAM fails closed when the PAM conversation is missing or fails.
- **M-1 (`src/remote_reader.cpp`, `src/doctor_cli.cpp`):** Enforced RFC 9525 SAN-only hostname matching (`X509_CHECK_FLAG_NEVER_CHECK_SUBJECT` / direct `NID_subject_alt_name` `GEN_DNS` inspection), eliminating OpenSSL 3.x Subject CN fallback.
- **M-2 (`src/deadline_cli.cpp`):** Isolated PC/SC recovery probes inside bounded forked workers with hard `SIGKILL` teardown (preventing parent hangs and pre-`fork` `libpcsclite` initialization).
- **M-3 (`src/presentation.cpp`):** Bounded in-memory coordinator history (`max_retained_history = 64`) and removed raw challenge retention.
- **M-4 (`src/remote_transport.cpp`):** Propagated TCP client disconnects to `PilotReader::disconnect()` so a cancelled client releases the reader slot once the current PC/SC call returns.
- **M-5 (`src/deadline_cli.cpp`, `src/deadline_supervisor.cpp`):** Checked `close_range` with deterministic FD-closing fallback, switched child exit to `::_exit` under `catch (...)`, and retried `waitpid` on `EINTR`.
- **M-6 (`src/bindings.cpp`):** Serialized binding-store changes so concurrent `enroll-key --add` and `revoke-key` cannot restore a revoked key.
- **L-1 / L-2 / L-3 / I-1:** Added RAII `OPENSSL_cleanse` for private key buffers, constant-time `CRYPTO_memcmp` allowlist scanning (enforced immediately after `SSL_accept`), `AF_UNIX` NUL-byte rejection, `max_accepts_per_step` listener bounds, `SOCK_CLOEXEC`/`FD_CLOEXEC` socket flags, and strict 3-digit HTTP status parsing.

## Static OpenSSL Security Rebuild Policy

All prebuilt CLI and C SDK release binaries embed OpenSSL 3 statically (`-DOPENSSL_USE_STATIC_LIBS=ON`):

- **`mateusz-klatt/pyloros` CLI and C SDK archives:** `pylorosctl` / `pylorosctl.exe` and `libpyloros.so` / `libpyloros.dylib` / `pyloros.dll` across `linux_amd64`, `linux_arm64`, `darwin_arm64`, `darwin_amd64`, and `windows_amd64`.
- **Downstream packages redistributing those binaries:** `ie.klatt.pyloros:pyloros` native JARs on Maven Central (`mateusz-klatt/pyloros-java`), and the `Pyloros.Tray` Windows installer bundling `pylorosctl.exe` (`mateusz-klatt/pyloros-dotnet`).
- **Programs that use the `Pyloros` NuGet package:** the package contains only managed code. The program brings the library from the C SDK archive itself, so its author must replace that file and the SHA-256 that the program expects.

Because OpenSSL is linked statically into those artifacts, operating-system OpenSSL updates on end-user machines do **not** patch them. By contrast, `pam_pyloros.so` — both in the prebuilt `pyloros-pam_<version>_linux_amd64.tar.gz` / `pyloros-pam_<version>_linux_arm64.tar.gz` archives and when built from source against the host distribution's shared OpenSSL (the default when `-DOPENSSL_USE_STATIC_LIBS=ON` is not set) — links dynamically against `libssl.so.3` and `libcrypto.so.3`, so it receives distro OpenSSL updates automatically without rebuilding Pyloros.

Release builds take static OpenSSL 3 from these sources:

- **`linux_amd64` and `linux_arm64`:** Ubuntu 24.04 apt `libssl-dev`, which Ubuntu maintains. Ubuntu adds security fixes without changing the version text, so these files always say `OpenSSL 3.0.13`. The release runner logs show the exact package version.
- **`darwin_arm64` and `darwin_amd64`:** Homebrew `openssl@3`.
- **`windows_amd64`:** the official source archive of an OpenSSL LTS release, pinned by SHA-256 and built in the release workflow by `.github/scripts/windows_openssl.py`. A release stops before signing if OpenSSL has published a newer patch release of that series, or if support for the series has ended. The signed files must contain exactly the pinned version. See [Updating OpenSSL for Windows](docs/release.md#updating-openssl-for-windows).

`.github/scripts/stage_prerelease.py` rejects files that need a separate OpenSSL library, and the release provenance covers every archive.

When an OpenSSL security advisory is published, Pyloros follows this triage and rebuild policy (using OpenSSL's official severity scale). A fix is *available* when the OpenSSL project has published it in the pinned LTS series (Windows) or when the GitHub-hosted release runners can install the patched package (Linux and macOS):

- **Critical severity** affecting TLS 1.3, X.509 certificate/chain verification, ECDSA/RSA, or `libcrypto`/`libssl` code paths used by Pyloros: publish a synchronized patch release (`1.x.(y+1)`) across `pyloros`, `pyloros-java`, and `pyloros-dotnet` (including the Windows Tray installer) as soon as the fix is available — target within **72 hours**.
- **High severity** affecting used code paths: publish a synchronized patch release across all three repositories within **7 days** after the fix is available.
- **Moderate severity** affecting used code paths: include in the next scheduled patch or minor release, or within **30 days** after the fix is available.
- **Low severity, or advisories affecting only unused subsystems** (for example CMS, DTLS, QUIC, SM2, or the FIPS provider): assess and record non-applicability in release notes or a security advisory. The next regular release contains the updated OpenSSL: Linux and macOS builds install the current package, and Windows releases require the newest patch release.

Every security rebuild goes through the full signed release pipeline without bypassing controls: confirm the updated OpenSSL package version in the release runner logs, keep full platform signatures (Apple Developer ID + notarization, Certum Authenticode, Sigstore Cosign, GPG) and build provenance attestations intact, and list the addressed OpenSSL CVE identifiers in `CHANGELOG.md` and the GitHub release notes across all affected repositories.

## Release Integrity & Supply-Chain Controls

- Every GitHub Actions step in `.github/workflows/` is pinned to an immutable full commit SHA.
- Release builds execute without signing secrets. The Apple Developer ID / notarization (`darwin_arm64`, `darwin_amd64`) and Certum Authenticode (`windows_amd64`) signing jobs cover both the CLI and the C library (`libpyloros.dylib`, `pyloros.dll`) and run in the owner-approved `release` environment, followed by independent zero-secret verification jobs. The `publish` job, which signs `checksums.txt` with Sigstore Cosign and creates the build provenance attestation, declares no environment: it uses only the workflow's OIDC identity and runs after the approved signing jobs and the verification jobs succeed. A separate job, `Upload the verified GitHub release draft`, uploads the assets to a draft release with only `contents: write` and no OIDC token; publishing the draft is a separate manual step.
