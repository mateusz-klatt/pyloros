# Changelog

All notable changes to Pyloros are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.6.0] - 2027-01-02

Optional Windows Hello approval for remote PAM alongside existing NFC token
flows. The public C ABI remains at 1.0 (`pyloros-java` stays compatible at
`1.5.2`; `pyloros-dotnet` and `Pyloros.Tray` move to `1.6.0` for Windows Hello).

### Added

- Optional Windows Hello approval (protocol 5, off by default) for remote PAM
  (#175): `windows_hello = off | optional | required` in `remote.conf`,
  repeatable `allow_windows_hello = <host_alias>` in `proxy.conf`,
  `pylorosctl hello enroll|list|revoke` storing records under
  `/etc/security/pyloros-hello/<account>`, `--jsonl-events 4` with inherited
  anonymous pipes (`--hello-in-handle` / `--hello-out-handle` on Windows,
  `--hello-in-fd` / `--hello-out-fd` on POSIX), readerless proxy startup when
  only Hello is used, and pre-request server SPKI pin checking. A Hello key is
  never described as TPM- or hardware-bound in 1.6.0 (hardware protection is
  not verified). See [docs/windows-hello.md](docs/windows-hello.md) and
  [SECURITY.md](SECURITY.md#known-limitations).
- `pyloros_client_open_remote` and `pylorosctl remote verify` fail closed when
  `windows_hello = required` and keep using protocol 3 card verification when
  `windows_hello = optional`. `pylorosctl doctor` warns on short Hello
  timeouts (`timeout_ms < 40000` or `request_timeout_ms < 30000`).
- Offline TPM attestation verification library and fuzz target for future
  1.7.0 work (#194). Not wired into enrollment or login in 1.6.0.

### Fixed

- On Windows, a program that the application started during an approval could
  keep the connection to the reader host open. After a cancel the reader then
  stayed busy until the time limit (#191).
- Release script error handling fixes (#192) and clarification of which
  packages bundle OpenSSL (#193).

## [1.5.2] - 2027-01-01

Update Pyloros on Windows. The code is the same as in 1.5.1, so Linux and macOS
do not need this update.

### Security

- The Windows CLI and C library now contain OpenSSL 3.5 LTS (3.5.10), built
  from the official source archive. Version 1.5.1 contains 3.6.5 from the
  GitHub runner, and OpenSSL no longer supports the 3.6 series. A release now
  requires the newest patch release of the LTS series for Windows. See
  [Updating OpenSSL for Windows](docs/release.md#updating-openssl-for-windows).
- A .NET program on Windows brings its own `pyloros.dll`. Replace this file
  together with the SHA-256 that the program expects. The NuGet package stays
  at 1.5.1, because it contains no OpenSSL.

## [1.5.1] - 2027-01-01

### Fixed

- In local and `supervisor=` modes, a C++ exception from the application's
  PAM conversation while asking the user to tap a token no longer terminates
  the application. The module continues to check the token. Remote PAM still
  stops the attempt if it cannot display the comparison code.

## [1.5.0] - 2026-12-31

### Changed

- Remote `pam_pyloros.so` now requires [protocol 4](docs/operation-binding.md).
  The comparison code and token proof bind the PAM service, account and
  optional requester and terminal. The module sends the profiles enrolled
  for the account and refuses invalid fields before connecting.
- **Upgrade the reader host first.** Restart the new console proxy or
  update Windows Tray with its bundled proxy before upgrading remote PAM.
  A 1.4.0 proxy or a display without `--jsonl-events 3` refuses the new
  module with HTTP 426. There is no protocol fallback. Direct local PAM,
  `supervisor=`, the SDKs and `pylorosctl remote verify` are unchanged.

### Added

- `serve-proxy` shows the PAM operation for protocol 4 and marks requests
  from protocols 2 and 3 as `[operation not stated]`. JSONL events version 3
  lets the display confirm the operation digest before a tap is accepted.

## [1.4.0] - 2026-12-24

### Added

- `serve-proxy --approval-mode jsonl` adds the PC/SC status as `pcsc` to a
  `failed` event when the reader reported one. The Windows tray can then show
  this status next to the reason.
- `serve-proxy --approval-mode jsonl --jsonl-events 2` adds the event
  `tap_again`, which says that a tap broke off and the same request waits for
  another one. Without the option the events are the same as before.
- Every command answers `--help` and `-h` with its own usage and exit status 0,
  for example `pylorosctl pki --help` or `pylorosctl remote verify -h`. Before,
  only `serve-proxy` did. Further on in the command line, `-h` is an ordinary
  argument as before.
- `pylorosctl doctor --remote-config <remote.conf> --connect` checks the
  connection to the proxy without a tap and without reserving the reader:
  network, TLS, both certificates, `allow_client` and the Host header. For such
  a check the proxy prints `Rejected before reservation: ... HTTP 426`.
- In the last 30 days of this host's client certificate, the remote mode of the
  PAM module shows its end date after each successful tap. Once it has expired,
  the message is `this host's certificate has expired. Renew it.` instead of
  `cannot reach the reader`.

### Changed

- A token that leaves the reader too early no longer ends the request. The same
  request waits for another tap: at most three in all, and only until its
  deadline, which does not move. Lift the token before you tap again. The proxy
  console prints `Tap again`, and direct local PAM shows a message. To end such
  a request early, reject it at the reader.
- The PAM prompts now ask you to hold the token on the reader until the result
  appears. Many readers beep as soon as they detect the token, before it has
  signed. In remote mode, the message after a failed signature asks you to try
  again and hold the token.
- An unknown command prints the usage of all commands. A wrong option prints
  only the usage of its command.
- Errors about files that cannot be opened or created now give the reason, for
  example `Permission denied`.
- If `pylorosctl remote verify` does not accept the certificate of the proxy, it
  now gives the reason, for example `hostname mismatch`.

### Fixed

- Commands that change account bindings wait at most 10 seconds for another
  such command. Then they stop with a message and change nothing. Before, a
  suspended command could block all later ones without a message.
- `serve-deadline` waits at most one second for a recovery probe that it has
  killed, and for a killed worker when the service stops. Before, a process stuck
  in the kernel could hang the supervisor.
- A token that leaves the reader during the exchange (PC/SC `0x80100016`) is
  now reported as `card removed during exchange`, no longer as
  `card exchange error`.
- The README and `docs/prerelease.md` said that you have to build
  `pam_pyloros.so` from source. Since 1.3.0, releases have it in separate
  archives.
- The README said that `sudo -n` can start a request at the reader. `sudo` and
  `sudo-rs` refuse before that, unless the `sudoers` option
  `noninteractive_auth` of traditional `sudo` is on.

## [1.3.2] - 2026-12-21

### Added

- The local, non-payment `emv export-key` and `emv prove` commands recognize
  Visa CA index `0x10` without an external PEM file. See the
  [Visa key scope](SECURITY.md#visa-ca-index-0x10). The C ABI and the PAM
  and remote authentication policies are unchanged.

### Fixed

- Unsupported EMV certificate authorities now report the network and the
  two-digit hexadecimal CA index, without printing card identifiers.

## [1.3.0] - 2026-12-20

### Added

- **Linux PAM release archives:** releases now include signed and attested
  `pyloros-pam_<version>_linux_amd64.tar.gz` and
  `pyloros-pam_<version>_linux_arm64.tar.gz` archives containing
  `lib/pyloros/pam_pyloros.so` linked with full `RELRO`, `BIND_NOW`, and
  `NODELETE` against the host distribution's shared `libpam.so.0`,
  `libpcsclite.so.1`, `libssl.so.3`, and `libcrypto.so.3` (`GLIBC <= 2.39` /
  `GLIBCXX <= 3.4.32`, Ubuntu 24.04 LTS and Debian 13+ compatible).
- **Reproducible `Release` builds:** `Release` builds apply compiler and linker
  path-mapping / determinism flags across Linux, macOS, and Windows MSVC, and
  prerelease staging verifies byte-for-byte identical outputs across two
  independent checkout and build paths on all five target platforms.
- **Release CI gate and documentation:** `release.yml` verifies green `CI` on
  the exact release commit before building or signing (`check_release_ci.py`),
  `SECURITY.md` defines the static OpenSSL security rebuild policy,
  `README.md` covers tap-only `sudo`, `sudo-rs`, and certificate expiry
  behavior, and `docs/pyl6-approval-binding.md` records the PYL-6
  operation-bound approval design decisions.

### Changed

- **`serve-deadline --delegate-uid` (breaking CLI syntax):** passing
  `--delegate-uid <uid>` without an account scope now stops startup with an
  error showing the required syntax. Specify an explicit allowlist
  (`--delegate-uid <uid>:<user1,user2,...>`) or opt in to full scope explicitly
  (`--delegate-uid <uid>:*`).
- **`pylorosctl remote verify`:** negotiates Protocol v3 allowed-token profiles
  with the reader proxy (`X-Pyloros-Protocol: 3` and `X-Pyloros-Token-Kinds`).
  It derives the requested profiles from the keys passed on the command line.

### Fixed

- **Remote client DNS deadlines:** hostname resolution in the remote client
  (`pam_pyloros.so` and `pylorosctl remote verify`) now enforces the attempt
  deadline via bounded detached lookup workers (capped at 16 concurrent
  workers) instead of blocking indefinitely in `getaddrinfo`.
- **Proxy stop and operator-rejection bounds during card exchanges:**
  `serve-proxy` checks stop, disconnect, deadline, and operator rejection
  (`cancel_flag`) before each APDU in multi-APDU EMV/PIV sessions without
  nested locks, aborting remaining APDUs promptly, suppressing late proofs with
  `403 Forbidden` when rejected by the operator, and preserving
  `post_cancel_cooldown` on non-approved attempts.
- **Remote PAM tap-timeout diagnostic:** when an mTLS attempt times out after
  receiving `102 Processing` (reader reserved, no token tapped before
  `timeout_ms`), `pam_pyloros.so` reports
  `Pyloros: no token was presented in time.` instead of
  `Pyloros: cannot reach the reader. Check that the reader service is running.`.
- **`pylorosctl serve-proxy --help`:** prints usage to `stdout` and exits with
  status `0` instead of `2`.

## [1.2.0] - 2026-12-18

### Added

- **macOS on Intel:** releases now include signed and notarized `darwin_amd64`
  archives of the CLI and the C library, for macOS 15 or newer.

### Changed

- **Release builds:** `pylorosctl` no longer contains fault injection used by
  the tests, and `libpyloros.so` binds its symbols at load time (`BIND_NOW`).

### Fixed

- **`serve-proxy` shutdown:** a waiting request that two threads reject at the
  same time no longer polls the reader again. Such a request was always
  answered with HTTP 403.
- **Clients that are not on the allowlist:** the proxy keeps the connection open
  for up to one second after its HTTP 403 answer. Before, the client could see a
  connection error instead of the answer.

## [1.1.0] - 2026-12-18

### Added

- **Native remote client C ABI 1.0 (`include/pyloros/pyloros.h`, `PYLOROS_ABI_V1_0`):**
  - Ten C entry points (`pyloros_abi_version`, `pyloros_client_open_remote`,
    `pyloros_attempt_start`, `pyloros_attempt_poll`, `pyloros_attempt_get_prompt`,
    `pyloros_attempt_ack_prompt`, `pyloros_attempt_cancel`,
    `pyloros_attempt_release`, `pyloros_client_close`, `pyloros_client_release`)
    over generation-tagged opaque handles with bounded worker concurrency,
    prompt acknowledgement tracking (`PYLOROS_RESULT_RESPONSE_BEFORE_ACK`), and
    cancellation wakeup pipes/loopback sockets (`libpyloros.so` on Linux
    `x86_64`/`arm64`, `libpyloros.dylib` on macOS `arm64` with
    `@rpath/libpyloros.dylib`, and `pyloros.dll` on Windows `x64` with
    `VS_VERSION_INFO`, `/MT` static CRT, and `/DEPENDENTLOADFLAG:0x800`).
  - Split `pyloros_remote_client` from PC/SC, Linux-PAM, and server transport
    dependencies so SDK consumers carry zero smart-card or PAM link
    dependencies, and stage 4-RID SDK archives
    (`libpyloros_<version>_<os>_<arch>.{tar.gz,zip}`) verified for exact symbol
    exports, hidden C++/OpenSSL symbols, absence of test hooks, and system-only
    dynamic imports. Releases now include these archives: `libpyloros.dylib` is
    Developer ID signed and notarized, and `pyloros.dll` is Authenticode signed.
    Every archive ships the frozen header with identical bytes.
- Add `pylorosctl serve-proxy --approval-mode jsonl` for the Windows tray.
  The proxy waits for the matching display acknowledgment before accepting
  a fresh tap. The tray can reject the matching request or shut down the
  proxy over the command pipe. If the tray stops reading for 5 seconds, the
  proxy cancels the request and exits with status 1. A client that disconnects
  before the acknowledgment releases the reader, and `busy` is reported at most
  once every 5 seconds per client.
- The reader proxy accepts protocol v3 alongside v2. A v3 client names its
  allowed token profiles, and the proxy intersects them with its optional
  `allowed_token_kinds` policy before reserving the reader. An empty
  intersection returns HTTP 422. The proxy also enforces its configured
  policy for v2 clients.

### Security

- Enforce Windows NTFS private key ACL checks at read time across TLS
  credential loaders (`pylorosctl serve-proxy`, `pylorosctl remote`, and
  `pylorosctl doctor`): private key files are opened with
  `FILE_FLAG_OPEN_REPARSE_POINT` (final path component), and loaders reject
  reparse points, non-regular files, untrusted owners, null DACLs, unsupported
  ACE types (closed set: `ACCESS_ALLOWED`/`ACCESS_DENIED`), and read, write,
  append, delete, `WRITE_DAC`, or `WRITE_OWNER` access by accounts other than
  the current user, `SYSTEM`, and `Administrators` (upgrading the `1.0.1`
  `doctor` warning to fail-closed enforcement).
- Apply the same Windows checks to `proxy.conf`, `remote.conf`, the CA anchor
  and the certificate, matching the POSIX loaders: reparse points, non-regular
  files, untrusted owners, null DACLs and unsupported ACE types are rejected,
  and so are write, append, delete, `WRITE_DAC` and `WRITE_OWNER` rights for
  other accounts. Other accounts may still read these files. Only ACEs that
  apply to the file count, so inherit-only entries and the right to create
  files in the parent directory are not treated as write access.
- Treat an `OWNER RIGHTS` (`S-1-3-4`) entry as the file's owner on Windows:
  it is accepted only when the owner passes the owner check, on every file
  including private keys. Python 3.13 and later put this entry on
  `tempfile.mkdtemp()` directories. A file with an untrusted owner is still
  rejected, and the entry never hides another account's rights.
- Open every configuration and credential file on Windows without write
  sharing, so its content cannot change while it is read. A read fails with
  "is open for writing or locked by another process" while another program has the file
  open for writing, and a rename over a file that is being read must be retried.
- Isolate private static OpenSSL and socket runtimes in packaged SDK libraries:
  static-OpenSSL builds initialize their embedded OpenSSL copy once in
  `pyloros_client_open_remote` with
  `OPENSSL_INIT_NO_LOAD_CONFIG | OPENSSL_INIT_NO_ATEXIT` before reading or
  cleansing TLS credentials, never call `OPENSSL_cleanup()`, self-pin the shared
  library image before spawning workers, release private OpenSSL thread-local
  state via `OPENSSL_thread_stop()` on Windows, and keep the Winsock runtime
  alive across process exit so host `OPENSSL_CONF` / `OPENSSL_MODULES` cannot
  reconfigure the packaged library and process exit with an active worker remains
  safe. Packaged SDK binaries make no FIPS compliance claim.

### Changed

- The proxy's approval prompt shows the protocol version and effective token
  profiles. A v2 request carrying the v3-only `X-Pyloros-Token-Kinds` header
  receives HTTP 400 before reader reservation.
- **Windows:** a configuration, CA or certificate file that another account
  can write, or that another account owns, no longer loads. Files under
  `%ProgramData%` that keep the default inherited ACL still load when the
  account that created them also runs Pyloros; see `examples/windows/README.md`
  for `icacls` repair steps.
- **Windows:** `ca_cert`, `client_cert` and `client_key` in a client
  configuration must start with a drive letter (`C:\...` or `C:/...`). UNC
  paths (`\\server\share\...`) and the `\\?\` and `\\.\` namespaces, which 1.0.x
  accepted as absolute, are rejected. In a proxy configuration relative paths
  still work, but UNC and device paths are rejected too. Files on a mapped
  network drive still load.
- A non-ASCII character in a configuration file is now reported as such
  ("values, including paths, must be ASCII") instead of as an invalid control
  character. Configuration files were already ASCII-only.

### Fixed

- Fix ThreadSanitizer data races in POSIX signal flags and deadline-supervisor
  tests, and add Linux ASan+UBSan and TSan CI checks alongside C11 and C++20
  public C ABI consumer verification.

### Documentation

- Document remote mTLS 1.3 transport over Cloudflare Tunnel TCP passthrough
  (`docs/cloudflare-tunnel.md`), the C ABI 1.0 and shared SDK contract
  (`docs/c-abi.md`, `docs/windows-c-abi.md`), and the `1.1.0` verification
  scope.

## [1.0.1] - 2026-12-15

### Changed

- `pylorosctl serve-proxy` now ends each `Failed:` console line with a
  reason from a closed list and, for PC/SC errors, the status code. The
  reasons are `reader unavailable`, `card busy in another program`,
  `card removed during exchange`, `card reset by another program`,
  `card exchange error`, `token returned an error`, and `unsupported token`.
  Example: `Failed: [host] code XXXX-XXXX (card removed during exchange, PC/SC 0x80100069).`
  The reason is a diagnostic hint, not an authentication result. No card data
  is printed, and HTTP status codes and client and PAM messages are unchanged.

### Fixed

- Check out Linux PAM service files, systemd units and shell scripts with LF
  line endings on every platform, so files copied from a Windows checkout work
  on Linux.

### Security

- Warn in `pylorosctl doctor` on Windows when a configured proxy or remote
  private key file is a reparse point, owned by an untrusted SID, or readable
  by accounts other than the current user, `SYSTEM`, and `Administrators`
  (warning only; read-side enforcement is planned for `1.1.0`).

### Documentation

- Document how to migrate pilot PAM services and remote TLS configuration,
  the required Linux runtime symbols, the statically linked OpenSSL versions,
  and the scope of the v1.0.0 hardware trial.

## [1.0.0] - 2026-12-14

### Added
- **Unified multi-token NFC authentication (`pyloros_token`, `PYLOROSKEYS1`):**
  - Interchangeable cryptographic challenge authentication for **PIV ECDSA P-256** (slot `9E`), **Mastercard CDA** (including **Walletmor** implants, CA-free at signing time), and **Visa qVSDC fDDA v1** (CA-free at signing time).
  - Multi-key account binding store (`/etc/security/pyloros/<user>`, up to 16 keys per account) via `pylorosctl enroll-key [--add] [--offline]`, `pylorosctl list-keys`, and atomic `pylorosctl revoke-key (<sha256-prefix> | --all)`.
  - Read-only public-key extraction via `pylorosctl piv export-key` (`5FC101` + Yubico `GET METADATA`) and `pylorosctl emv export-key --print-kind [--ca-key]`.
- **Stateless cross-platform HTTPS mTLS 1.3 reader proxy (`serve-proxy` & `pam_pyloros.so remote=`):**
  - Cross-platform C++20 TLS 1.3 transport (POSIX + Winsock2, OpenSSL 3.x & 4.x portable) with private CA verification, RFC 9525 DNS SAN matching against the configured name (no wildcards, no CN fallback, no leading-dot names), constant-time leaf SHA-256 `ClientAllowlist`, and single-use `PendingAttempt` local verification.
- **Conscious Request Approval:**
  - Deterministic 40-bit Crockford Base32 comparison codes (`XXXX-XXXX`) derived on both client and proxy via RFC 8446 §7.5 `SSL_export_keying_material` (`"EXPORTER-pyloros-approval-v1"` + full 32-byte challenge).
  - Protocol 2: the proxy confirms the reader reservation with an interim `102 Processing` response, and clients show the tap prompt only after it (no prompt on `409`, `403`, or timeout). Mixed protocol versions fail closed (`426 Upgrade Required`).
  - `[host-alias] code XXXX-XXXX (<N>s)` prompts in `serve-proxy` (with `r`/`reject` -> HTTP `403 Forbidden` for the request on the console and `q`/`quit` controls), code and reader DNS name prompts in `pylorosctl remote verify` and `pam_pyloros.so` (`PAM_TEXT_INFO` shown even under `PAM_SILENT`; fail closed if the PAM conversation is missing or fails; zero-secret `pam_syslog`), `409 Conflict` (`busy`) for concurrent hosts, and a 2-second cooldown after every reservation that did not end with a signature.
- **Built-in PKI, diagnostics, and remote testing CLI:**
  - `pylorosctl pki init-ca | issue-server | issue-client | fingerprint` (native EC P-256 X.509v3 generation with POSIX `O_NOFOLLOW` + `0600` key permissions, protected NTFS ACLs on Windows, and atomic key/certificate pair writes; zero external `openssl` CLI or WSL required).
  - `pylorosctl doctor` (offline checks for PC/SC reader, TLS key file permissions on POSIX, CA chain, certificate validity/expiry windows, EKU, DNS SAN, and remote `host_header` consistency).
  - `pylorosctl remote check-config` and `pylorosctl remote verify` (unprivileged end-to-end mTLS 1.3 tap test), plus `pylorosctl --version` / `-V`.
- **Local Linux-PAM freshness & bounded-wait supervisor:**
  - `PilotReader` fresh-presentation enforcement in local `pam_pyloros.so` and the `pylorosctl serve-deadline` Unix-socket supervisor run as root (`pam_pyloros.so supervisor=`) with isolated forked workers and hard `SIGKILL` deadlines.
  - Legacy card UID bindings accepted only in direct local mode with the `allow_legacy_uid` module option; distinct user messages for busy, rejected, timed-out, unreachable, and not-enrolled results; `pam_fail_delay` after a failed attempt.
  - Exact PC/SC reader names for `--reader`, `reader =`, and `reader=`; automatic selection picks only an ACS ACR1252 contactless slot.
- **Deployment kits & verifiable signed release pipeline:**
  - Hardened `examples/systemd/` units (`pyloros-proxy.service`, `pyloros-deadline.service`), `examples/config/` templates (client TLS files under `/etc/pyloros/remote/`), `examples/pam.d/` service files that check the password first, and native `examples/windows/` PowerShell deployment scripts (`init-pki.ps1` with locale-independent SID `icacls` ACLs, `export-token-keys.ps1`, `install/uninstall-firewall.ps1`, `run-proxy.ps1`) validated in CI.
  - Embedded Windows application icon (`Π`+NFC, `assets/windows/pyloros.{svg,ico}`) and `VS_VERSION_INFO` resources verified after Certum signing.
  - Multi-architecture signed release workflow (`linux_amd64`, `linux_arm64`, notarized `darwin_arm64`, Certum-signed `windows_amd64`, Sigstore Cosign `checksums.txt` + build provenance) that verifies its own signatures and attestations before uploading a draft, and resumes an interrupted draft upload without overwriting assets.

### Security
- Documented known limitations in `SECURITY.md`: EMV proofs bind only 4 bytes of the challenge (use `piv-p256` in remote mode), the reader host is trusted, direct local mode has no reservation shared between processes, and the pre-authentication limit is not access control.
- Strict key-file policy (`0640` server / `0600` client, owner check, encrypted keys rejected without a prompt) applied by every command; serialized binding-store changes; pre-authentication connection limit per IPv4 address or IPv6 /64.
- Pre-`1.0.0` internal review findings fixed (`SECURITY.md`; limitations above are documented instead): monotonic socket-BIO deadlines and active socket shutdown against Slowloris DoS, POSIX `O_NOFOLLOW` + `S_ISREG` + `KeyFilePolicy` (`0640`/`0600`) + absolute PAM paths, `SO_PEERCRED` server UID verification and socket-directory validation on `supervisor=`, RFC 9525 `NEVER_CHECK_SUBJECT`, forked `SIGKILL` recovery probes, bounded presentation history without raw challenges, TCP disconnect slot cancellation, `close_range` fallback + `::_exit` + `EINTR`-safe `waitpid`, RAII `OPENSSL_cleanse`, constant-time `CRYPTO_memcmp` allowlist lookup right after `SSL_accept`, `AF_UNIX` NUL-byte rejection, `max_accepts_per_step` listener bounds, and `SOCK_CLOEXEC`/`FD_CLOEXEC` socket flags.
