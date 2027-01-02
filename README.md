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

A stateless HTTPS mTLS 1.3 reader proxy (`pylorosctl serve-proxy`) runs on the workstation attached to your USB PC/SC contactless reader (Windows, macOS, or Linux). The remote Linux host verifies each hardware signature locally against `/etc/security/pyloros/<user>`. Remote mode never falls back to card UID matching.

**Upgrade the reader host first.** The 1.4.0 module uses protocol 2. Starting with 1.5.0, `pam_pyloros.so remote=` requires [protocol 4](docs/operation-binding.md). The client and proxy each derive the 32-byte challenge from a fresh random nonce and the PAM operation. They use that challenge for the token proof and the TLS comparison code.

Before tapping, check the requesting host, service, account and any requester and terminal shown at the reader. Compare the code (`XXXX-XXXX`) with the one in the Linux terminal. Reject unexpected requests even if the codes match. For `sudo`, the account is normally the invoking user. The approval covers authentication only. It does not identify a command or the target account.

```mermaid
sequenceDiagram
    autonumber
    participant User as Operator / User
    participant Linux as Remote Linux Host (sudo / pam_pyloros.so)
    participant Proxy as Stateless Reader Proxy (Windows / macOS / Linux)
    participant Token as NFC Token (YubiKey PIV / Walletmor / Visa)

    Linux->>Proxy: TLS 1.3 mTLS handshake (private CA, RFC 9525 exact DNS SAN, leaf SHA-256 allowlist)
    Linux->>Proxy: POST /v1/pyloros/challenge (protocol 4, profiles, PAM operation, 32-byte nonce)
    Note over Linux,Proxy: Both derive the bound challenge and the TLS comparison code
    Proxy->>Proxy: Reserve the reader (busy reader: HTTP 409, no prompt anywhere)
    Proxy-->>Linux: HTTP 102 Processing (reader reserved)
    Proxy-->>User: Host alias, PAM operation, code XXXX-XXXX and time left
    Linux-->>User: PAM prompt: request code XXXX-XXXX via reader <server DNS name> (TTL)
    User->>Token: Checks the operation and both codes, then taps the NFC token
    Proxy->>Token: Exclusive PC/SC session (auto-detects PIV P-256, Mastercard CDA, or Visa fDDA)
    Token-->>Proxy: Hardware signature (DER ECDSA or EMV 9F4B RSA, zero PAN/cardholder data)
    Proxy-->>Linux: HTTP 200 (X-Pyloros-Token-Kind + raw signature)
    Linux->>Linux: Atomic single-use PendingAttempt verification against /etc/security/pyloros/{user}
    Linux-->>User: Pyloros factor accepted (after the pam_unix.so password)
```

## Key capabilities

- **Multi-token cryptographic bindings (`PYLOROSKEYS1`):** Enroll up to 16 public keys per Unix account across **PIV ECDSA P-256** (slot `9E`), **Mastercard CDA** (including **Walletmor** implants), and **Visa qVSDC fDDA v1** — tap any enrolled token interchangeably with zero card-UID fallback.
- **Optional Windows Hello approval (1.6.0, off by default):** Approve remote PAM requests with Windows Hello via `Pyloros.Tray` 1.6.0 (`--jsonl-events 4`, protocol 5) using `windows_hello = off | optional | required` in `remote.conf`, `allow_windows_hello = <host_alias>` in `proxy.conf`, and `pylorosctl hello enroll|list|revoke`. Hardware protection of 1.6.0 Hello keys is not verified; see [docs/windows-hello.md](docs/windows-hello.md) and [SECURITY.md](SECURITY.md#known-limitations). Upgrade the reader host to 1.6.0 before turning it on.
- **Stateless mTLS 1.3 reader proxy:** Run `pylorosctl serve-proxy` natively on **Windows** (WinSCard), **macOS** (PCSC.framework), or **Linux** (`pcscd`). The proxy holds no account bindings or token verification keys and makes no authentication decisions.
- **Conscious Request Approval:** The proxy console shows the authenticated host alias, the TLS 1.3-bound comparison code (`XXXX-XXXX`), and the remaining TTL once it has reserved the reader. The PAM or CLI terminal shows the same code and the reader's DNS name only after that reservation. A second request while the reader is busy gets `409 Conflict` and no prompt. Press `r` + Enter on the proxy console to fail closed with HTTP `403 Forbidden`: a rejection typed while the request is on the console always ends it with `403`. If you reject before tapping, the card is never contacted; if the token was already tapped, the card may have been used, but its signature is discarded.
- **Built-in cross-platform PKI & diagnostics:** Bootstrap EC P-256 private CAs and exact-SAN mTLS certificates natively with `pylorosctl pki` (zero WSL or external `openssl` CLI required), validate deployments offline with `pylorosctl doctor` and `pylorosctl remote check-config`, and verify live remote mTLS handshakes from user space with `pylorosctl remote verify`.
- **Hardened local & supervised Linux-PAM:** Supports direct local readers (`PilotReader` fresh-presentation enforcement), an isolated `serve-deadline` Unix-socket supervisor run as root (`SO_PEERCRED` peer UID verification + forked `SIGKILL` recovery probes), atomic `list-keys` / `revoke-key`, hardened `examples/systemd/` units, and native `examples/windows/` PowerShell deployment kits.
- **Strict verification & signed releases:** CI enforces 100% GCC line coverage on Linux and Windows, 100% Clang/LLVM line and branch coverage on Linux, Windows, and macOS, and zero SonarQube Cloud findings or hotspots. Release archives are signed with **Sigstore Cosign**, **Apple Developer ID** notarization (`darwin_arm64`, `darwin_amd64`), and **Certum Authenticode** (`windows_amd64`).

## Supported contactless token profiles

| Profile (`enroll-key` kind) | Hardware examples | Cryptographic primitive | Challenge binding | Notes |
| --- | --- | --- | --- | --- |
| `piv-p256` | YubiKey 5 (slot `9E`), PIV tokens | ECDSA P-256 + SHA-256 | Full 32-byte challenge (`"Pyloros PIV authentication v1\0" \|\| challenge_32`) | Preferred, especially in remote mode. Use YubiKey firmware `>= 5.7.0` (unaffected by EUCLEAK CVE-2024-45678 / [YSA-2024-03](https://www.yubico.com/support/security-advisories/ysa-2024-03/)). |
| `emv-mastercard-cda` | Walletmor implant, Mastercard contactless cards | EMV CDA RSA (`>= 1024`-bit) + SHA-1 recovery | Deterministic 4-byte UN (`SHA-256("Pyloros EMV authentication v1\0" \|\| challenge_32)[0..4]`) | Zero-amount local CDA `GENERATE AC`; increments on-card `9F36` counter; no CA keys required on proxy. Only 4 bytes of the challenge are bound; see [SECURITY.md](SECURITY.md#known-limitations). Always pair with the account password. |
| `emv-visa-fdda` | Visa qVSDC contactless cards | EMV fDDA v1 RSA (`>= 1024`-bit) + SHA-1 recovery | Deterministic 4-byte UN + tag `9F69` Card Auth Data | Zero-amount local exchange; no CA keys required on proxy. Same 4-byte limit as above. Always pair with the account password. |

> Legacy card UID bindings (`enroll`) are not cryptographic: a contactless UID can be cloned. Local direct PAM accepts them only when the module line has the `allow_legacy_uid` option; `remote=` and `supervisor=` modes reject them. Cryptographic accounts never fall back to UID matching.

## Requirements

- **Reader:** Automatic reader selection picks only an ACS ACR1252 contactless (PICC) slot. For any other PC/SC reader, pass its exact name from `pylorosctl readers` with `--reader` (CLI), `reader =` (`proxy.conf`), or `reader=` (local PAM). SAM slots are always rejected.
- **Fresh presentation:** Every PAM or proxy request needs a token presented *after* the request reserved the reader; a token already on the reader must be lifted and presented again. A token permanently plugged in over USB (for example a YubiKey in CCID mode) therefore never completes a login. Use a contactless slot, or a contact reader with a removable card, where inserting the card counts as the tap. USB CCID names are useful for one-shot commands such as `pylorosctl piv export-key --reader ...`.
- **A tap that was too short:** If the token leaves the reader before it has signed, the same request waits for another tap: at most three in all, and only until its deadline.
- **Linux reader host or PAM host:** `pcscd` and `libpcsclite1`; `pamtester` for testing PAM services. On hosts with polkit, PC/SC status `0x8010006a` means access was denied; see the [pcsc-lite polkit policy](https://github.com/LudovicRousseau/PCSC/blob/master/doc/org.debian.pcsc-lite.policy).
- **Release archives** contain `pylorosctl` and the license files. The Linux archives require glibc 2.38 or newer, `libstdc++.so.6` providing `GLIBCXX_3.4.32`, and `libpcsclite.so.1`. Ubuntu 24.04 provides these dependencies. Build from source on Ubuntu 22.04, Debian 12, or RHEL 9. macOS archives need macOS 15 or newer. See [release requirements](docs/release.md#runtime-requirements).
- **PAM module:** since 1.3.0, `pam_pyloros.so` comes in separate archives for `linux_amd64` and `linux_arm64`; see [Official signed releases](#official-signed-releases). They need Ubuntu 24.04, Debian 13 or newer. On other Linux hosts that authenticate, [build it from source](#build-and-install-from-source).
- **Displaying the code:** the module cannot tell whether the PAM application actually showed the code. It fails closed only when there is no conversation function or the conversation reports an error, not when the application queues or drops the message (some screen lockers, older `sshd`; see below).
- **[Upgrade the reader host first](docs/remote-reader.md#upgrading-remote-pam-to-protocol-4).** Restart the new proxy in console mode or update Windows Tray with its bundled proxy. Then upgrade the remote PAM clients. A 1.4.0 proxy or a desktop view without `--jsonl-events 3` returns HTTP 426 before reservation. PAM never retries with an older protocol. Direct local PAM and `supervisor=` are unchanged. Keep the local PAM module and its deadline supervisor on the same version.
- **Pilot installations:** If your installed `/etc/pam.d/pyloros-test` has a `remote=` option from the pilot, follow the [pilot migration instructions](docs/release.md#upgrading-from-a-pilot-installation).

## Quickstart: remote Linux `sudo` via Windows, macOS, or Linux reader proxy

> **Windows users:** Use the turnkey PowerShell kit in [`examples/windows/`](examples/windows/README.md) (`init-pki.ps1`, `install-firewall.ps1`, `export-token-keys.ps1`, `run-proxy.ps1`) — zero WSL and zero external `openssl` CLI required.

### 1. Bootstrap a private mTLS 1.3 PKI (cross-platform)

On the reader host:

```sh
pylorosctl pki init-ca --out-dir ./pki
pylorosctl pki issue-server --ca-cert ./pki/ca.pem --ca-key ./pki/ca.key \
  --dns reader.home.internal --out-cert ./pki/server.pem --out-key ./pki/server.key
pylorosctl pki issue-client --ca-cert ./pki/ca.pem --ca-key ./pki/ca.key \
  --name workstation.home.internal --out-cert ./pki/client.pem --out-key ./pki/client.key
```

`issue-client` prints the exact `allow_client = <64-hex-sha256> workstation.home.internal` line for `proxy.conf`. Keep `server.key` private on the reader host. After issuing the certificates, move `ca.key` off the reader host to offline storage: anyone who takes over a host holding `ca.key` can issue a server certificate for the reader's name. Leaf certificates are valid for 365 days by default (`--days` changes this); see [Troubleshooting](#troubleshooting) for renewal.

On the remote Linux host, create the client directory and copy **only** `ca.pem`, `client.pem`, and `client.key` into it. Keep it separate from the account binding store `/etc/security/pyloros/`:

```sh
sudo install -d -o root -g root -m 0700 /etc/pyloros/remote
sudo install -o root -g root -m 0600 ca.pem client.pem client.key /etc/pyloros/remote/
```

### 2. Export public keys from your physical tokens

```sh
# YubiKey PIV slot 9E
pylorosctl piv export-key --print-kind > piv-p256.pem || rm -f piv-p256.pem

# Mastercard CDA / Walletmor implant or Visa fDDA (auto-detects kind on stderr)
pylorosctl emv export-key --print-kind > card.pem || rm -f card.pem
```

The EMV commands select the certificate authority by network and key index.
Since 1.3.2 the local CLI recognizes Visa index `0x10` in `emv export-key` and
`emv prove`. No external CA file is needed for that index. See the
[scope of the Visa key](SECURITY.md#visa-ca-index-0x10).
A contactless exchange can increment the card's transaction counter.
Keep the exported public key private and pair EMV with the account password.

For `piv-p256`, slot `9E` must already hold an ECC P-256 key generated on the token (for example `ykman piv keys generate --algorithm ECCP256 9e pub.pem`; see [`docs/piv-verification.md`](docs/piv-verification.md)). Generating a key replaces what is in the slot, so only do this on a token or slot you have set aside for Pyloros.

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

Start from [`examples/config/proxy.conf.example`](examples/config/proxy.conf.example) and [`examples/config/remote.conf.example`](examples/config/remote.conf.example) (and hardened [`examples/systemd/`](examples/systemd/pyloros-proxy.service) units on Linux). In `remote.conf`, set `connect_host` to an IP address or to a name with a single address. Keep the client `timeout_ms` longer than the proxy's `handshake_timeout_ms + request_timeout_ms`, so an expired approval is reported as a timeout.

```sh
# On the reader host: validate config, CA chain, EKU, DNS SAN, key permissions, and PC/SC reader
pylorosctl doctor --proxy-config /etc/pyloros/proxy.conf
pylorosctl serve-proxy --config /etc/pyloros/proxy.conf

# On the remote Linux host: install remote.conf, validate it, and run a live mTLS 1.3 tap test
sudo install -o root -g root -m 0600 remote.conf /etc/pyloros/remote/remote.conf
sudo pylorosctl doctor --remote-config /etc/pyloros/remote/remote.conf --connect
sudo pylorosctl remote check-config --config /etc/pyloros/remote/remote.conf
sudo pylorosctl remote verify --config /etc/pyloros/remote/remote.conf --key piv-p256:piv-p256.pem
```

With `--connect`, `doctor` also checks the connection to the proxy: network, TLS, both certificates, `allow_client` and the Host header. It needs no tap and does not reserve the reader, so it does not test the reader either. It does not compare versions. For such a check the proxy prints `Rejected before reservation: [<host-alias>] HTTP 426 (Unsupported protocol version).` This line is normal.

The CLI and SDKs still use protocol 3. A successful `remote verify` checks the token but does not test protocol 4. The new proxy shows `[operation not stated]` for these clients.

The proxy console shows the client's host alias and the code. The Linux terminal shows the same code and the reader's DNS name. Tap your token only if the two codes match, then hold it on the reader until the result appears. If you lift it too early, the console prints `Tap again` and the request stays open: lift the token and tap it again, or reject the request. To check rejection, type `r` + Enter on the proxy console. The client reports HTTP `403`.

### 5. Enable on a dedicated test PAM service

```sh
sudo install -o root -g root -m 0644 examples/pam.d/pyloros-remote-test /etc/pam.d/pyloros-remote-test
sudo pamtester pyloros-remote-test "$(id -un)" authenticate
```

With the new PAM module, the reader should show `service pyloros-remote-test` and your account. Check those fields and the codes before tapping.

The example service asks for the Unix password first (`auth requisite pam_unix.so`). A wrong password ends the attempt before any request reaches the reader. See [`examples/pam.d/pyloros-remote-test`](examples/pam.d/pyloros-remote-test) and [`docs/remote-reader.md`](docs/remote-reader.md) for full details.

### 6. Enable for `sudo` (keep a way back)

Only do this after step 5 works. A PAM mistake can lock you out of `sudo`.

1. **Open a root shell first and keep it open** until you have tested a new `sudo` in another terminal (`sudo -i`). On WSL you can always open one from Windows with `wsl -u root`, whatever the PAM state.
2. **Every account that uses `sudo` needs an enrolled binding.** With the module in the stack, an account without one, including `root` through `sudo`, cannot authenticate.
3. Add the module after the password check in `/etc/pam.d/sudo`. **This recipe is for Debian and Ubuntu only**, where a wrong password ends the stack inside `common-auth`. Put the module on the line after `@include common-auth`:

   ```text
   @include common-auth
   auth required /usr/local/lib/pyloros/pam_pyloros.so remote=/etc/pyloros/remote/remote.conf
   ```

   To limit Pyloros to a group, add `auth [success=1 default=ignore] pam_succeed_if.so user notingroup pyloros` directly before the module line.

   Do not copy this to other distributions without reading their stack. On Fedora and RHEL, `auth include system-auth` contains `sufficient pam_unix.so`, and a `sufficient` success inside an include skips the rest of the whole stack, so a Pyloros line after the include never runs after a correct password and there is no second factor.
4. In a **new** terminal, run `sudo -k && sudo id` and check all three:
   1. the code prompt appears before you tap, and the tap completes `sudo`;
   2. when you type `r` on the proxy console instead, `sudo` is refused (this proves the factor is enforced);
   3. a wrong password produces no request on the proxy console.
5. **To roll back,** remove the line from `/etc/pam.d/sudo` in the root shell.

#### Tap instead of the password (`auth sufficient`)

If you want a token tap to satisfy `sudo` without entering the Unix password first (with the password kept as a fallback), place `pam_pyloros.so` as `sufficient` **before** `@include common-auth` in `/etc/pam.d/sudo` on Debian and Ubuntu:

```text
auth sufficient /usr/local/lib/pyloros/pam_pyloros.so remote=/etc/pyloros/remote/remote.conf
@include common-auth
```

With this order:

- **Tap (`sudo id`, `sudo -i`):** a verified tap completes `sudo` at once without a password prompt.
- **Reject, timeout, or busy reader:** rejecting the request at the proxy console or in `Pyloros.Tray`, letting the client `timeout_ms` expire without a tap, or hitting a busy reader while another host holds the reservation (`Pyloros: the reader is busy with another request. Try again.`, with no second approval window in `Pyloros.Tray`) ends the Pyloros step and falls through to `@include common-auth`, so `sudo` asks for the Unix password at once.
- **Reader offline or unreachable:** when the proxy is offline or unreachable, `pam_pyloros.so` prints `Pyloros: cannot reach the reader. Check that the reader service is running.` and `sudo` falls back to the Unix password prompt instead of locking you out.
- **Trade-offs before `common-auth`:** because no password is checked before contacting the reader, any local program running under your account can allocate a pseudoterminal (PTY), invoke `sudo`, start a request at the reader, and read its comparison code — approval still requires a physical tap, so never tap for a prompt you did not initiate. Non-interactive `sudo -n` starts no request: `sudo` 1.9.17p2 and `sudo-rs` 0.2.13 refuse before they call PAM. Only the `sudoers` option `noninteractive_auth` of traditional `sudo` changes that. Before using `sufficient` with EMV tokens (`emv-mastercard-cda`, `emv-visa-fdda`), review the 4-byte challenge bound in [`SECURITY.md`](SECURITY.md).

Plan for these cases before relying on `sudo` integration:

- **Proxy down or unreachable:** with `auth required`, `sudo` fails with `Pyloros: cannot reach the reader. Check that the reader service is running.` (keep the root shell, the console, or `wsl -u root` available); with `auth sufficient`, `sudo` falls back to the Unix password prompt.
- **Expired certificate:** with an expired client certificate, `sudo` prints `Pyloros: this host's certificate has expired. Renew it.`; with an expired server certificate, it prints the same message as for an unreachable proxy. In both cases `sudo` fails closed when the tap is `required`, or falls back to the Unix password prompt when the tap is `sufficient`. Renew before the 365-day default runs out: in the last 30 days, each successful tap also shows the end date of the client certificate, and `pylorosctl doctor` warns about every certificate.
- **`sudo-rs` (default `sudo` on Ubuntu 26.04):** earlier protocol 2 trials used `sudo-rs` `0.2.13` locally on WSL and over SSH on Ubuntu 26.04 using `auth sufficient` before `@include common-auth`. Both PIV (`YubiKey`) and Mastercard CDA taps work, `sudo -i` works with a tap, the terminal shows the same request code as `Pyloros.Tray`, and a rejection, a busy reader on a second host, or a client timeout without a tap leads to the Unix password prompt and succeeds once the password is entered. Note one difference from traditional `sudo`: entering a **wrong** password after a rejected or timed-out tap causes `sudo-rs` to run the entire PAM stack again for the retry, opening a new request at the reader before asking for the password again (up to three attempts in total before `sudo-rs` refuses). When the proxy is off, `cannot reach the reader` and the password prompt appear at once. When the DNS server does not answer, they appear after `timeout_ms`.
- **Lockout protection:** `pam_pyloros.so` does not count failed attempts. With EMV tokens you need a lockout that counts failed taps. A `pam_faillock` `authfail` line after a `required` module also runs after a successful tap and records a failure, so a naive placement locks the account after a few good logins; a tested recipe is planned after 1.0.
- **`ssh`:** with password authentication, `sshd` shows PAM messages only after login. With keyboard-interactive authentication (`KbdInteractiveAuthentication yes`, `UsePAM yes`), OpenSSH before 10.3 holds them until the next prompt or the end of authentication, so the code is not shown before the tap; OpenSSH 10.3 and newer show it at once (check `sshd -V`). Where the code is not shown, do not use the remote reader for `sshd` logins.

## Local Linux-PAM & bounded-wait supervisor mode (`serve-deadline`)

When the NFC reader is attached directly to the Linux host, you can use either direct local PAM (`examples/pam.d/pyloros-test`) or the supervisor daemon (`examples/pam.d/pyloros-supervised-test` + `examples/systemd/pyloros-deadline.service`). The supervisor runs as root, isolates PC/SC card waits and recovery probes inside forked workers with hard `SIGKILL` deadlines, and verifies the server identity via `SO_PEERCRED`. Direct local mode has no reservation shared between processes: two logins at the same time compete for one tap. Use `supervisor=` if several logins can run at once.

```sh
# Preferred: run the supervisor from the hardened systemd unit (it creates /run/pyloros with mode 0700)
sudo install -o root -g root -m 0644 examples/systemd/pyloros-deadline.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now pyloros-deadline.service

# Or, for a quick test in a terminal:
sudo install -d -o root -g root -m 0700 /run/pyloros
sudo pylorosctl serve-deadline --socket /run/pyloros/reader.sock --timeout-ms 15000

sudo install -o root -g root -m 0644 examples/pam.d/pyloros-supervised-test /etc/pam.d/pyloros-supervised-test
sudo pamtester pyloros-supervised-test "$(id -un)" authenticate
```

If a supervisor started by hand was killed, delete the leftover `/run/pyloros/reader.sock` before starting it again; the systemd unit recreates `/run/pyloros` when it restarts. After an accepted attempt that did not succeed (including a signature nobody was left to receive, because the client left or the deadline passed), the supervisor stays busy for 2 seconds, so a retry within that window gets `the reader is busy`. An account without a usable enrollment is refused at once, with no tap prompt and no busy window. The supervisor uses the smaller of its own `--timeout-ms` and the module's `timeout_ms`, so the seconds in the tap prompt are an upper bound; keep `timeout_ms` in the PAM line no larger than the service's `--timeout-ms` (both default to 15000). In local modes the tap prompt is informational: if the PAM application cannot show it, the attempt still continues. With multiple PC/SC readers, pass the exact slot name from `pylorosctl readers` to `--reader`, or wrap `reader=...` in PAM brackets (`[reader=ACS ACR1252 Dual Reader [ACR1252 Dual Reader PICC\] 00 00]`). See [`docs/pcsc-deadline.md`](docs/pcsc-deadline.md), [`docs/pam-binding-access.md`](docs/pam-binding-access.md), and the [Linux-PAM configuration manual](https://man7.org/linux/man-pages/man5/pam.conf.5.html).

For random-UID Type A cards during legacy UID enrollment, see [ACS reader API §5.2.2.2](https://www.acs.com.hk/download-manual/7131/API-ACR1252U-CN-1.16.pdf#page=25) and [NXP AN10927 §2.1.1](https://www.nxp.com/docs/en/application-note/AN10927.pdf#page=5).

## Troubleshooting

- **Logs:** `pam_pyloros.so` writes one static line per failure to the auth log (`journalctl -t sudo`, `/var/log/auth.log`, or the log of the PAM service you tested). The supervisor logs under `journalctl -u pyloros-deadline`. Logs never contain account names, keys, challenges, signatures, or card data.
- **What the user sees** (exact texts; the log line goes to the auth log of the PAM service):

  | Message to the user | Mode | Log line | Meaning and what to check |
  | --- | --- | --- | --- |
  | `this login cannot be described to the reader.` | remote | `Cannot describe the PAM operation for the Pyloros reader` | Check the [PAM items and permitted characters](docs/operation-binding.md#character-and-size-rules). The module made no connection. |
  | `the reader does not allow this token profile.` | remote | `Pyloros remote reader refused the token profile` | Check that the presented token's profile is enrolled for the account and permitted by the proxy. |
  | `the request was rejected at the reader.` | remote | `Pyloros remote reader rejected the request after reserving the reader` | The operator rejected the request, or the reader could not display or verify it. Check the proxy diagnostics. |
  | `this host is not allowed to use the reader.` | remote | `Pyloros remote reader refused this host's certificate` | This host's client certificate is not on the proxy's `allow_client` list. |
  | `this host and the reader run different Pyloros versions. Upgrade both.` | remote | `Pyloros remote reader requires a different protocol version` | Upgrade the proxy and its display first, then the remote PAM clients. |
  | `the reader is busy with another request. Try again.` | remote, `supervisor=` | `Pyloros remote reader is busy with another request` / `Pyloros reader supervisor is busy` | Another request holds the reader, or less than 2 seconds have passed since a reservation that gave no signature (remote) or an attempt that did not succeed (`supervisor=`). Retry. |
  | `no token was presented in time.` | all | `Pyloros remote reader timed out waiting for the token` / `Pyloros reader supervisor deadline expired` / `Cannot read a card using the configured PC/SC readers` (direct local) | The deadline expired before a tap. With `supervisor=`, the message is the same after one or two taps that were too short. In every mode, a token already on the reader must be lifted and presented again. |
  | `the reader could not get a signature from the token. Try again and hold the token on the reader until the result appears.` | remote | `Pyloros remote reader could not get a signature from the token` | The token was tapped but did not sign. Usually it left the reader too early each time: a YubiKey needs about 0.6 seconds, and many readers beep as soon as they detect the token. Other causes are an unsupported token or slot. The proxy console and the history of `Pyloros.Tray` show the reason. |
  | `the reader is unavailable.` | remote, `supervisor=` | `Pyloros remote reader is unavailable` / `Pyloros reader supervisor reported reader unavailable` | No usable PC/SC reader on the reader host; check `pylorosctl readers` and `pcscd`. |
  | `the reader returned an error.` | remote | `Cannot contact the Pyloros remote reader` | Any other proxy response. For a refused request the proxy prints `Rejected before reservation: ... HTTP <status>`; an internal error (HTTP 500) prints nothing: restart the proxy and report it if it repeats. |
  | `cannot reach the reader. Check that the reader service is running.` | remote | `Cannot contact the Pyloros remote reader` | The proxy is not running, the network or firewall blocks it, or the TLS handshake failed (for example because the certificate of the proxy has expired). `sudo pylorosctl doctor --remote-config <remote.conf> --connect` shows the cause without a tap. |
  | `this host's certificate has expired. Renew it.` | remote | `The Pyloros client certificate of this host has expired` | The login failed, and the end date of this host's client certificate has passed, so the proxy refuses it. Issue a new one, see *Renewing certificates* below. If the date looks wrong, check the clock of this host. |
  | `this token is not enrolled for this account.` | remote, local | `Cannot verify the Pyloros token signature` | The tapped token signed, but its key is not enrolled for this account (`sudo pylorosctl list-keys <user>`). |
  | `this account has no usable token enrollment.` | `supervisor=` | `Pyloros reader supervisor found no usable key binding for the user` | No binding, a legacy UID binding, or an unreadable or invalid binding. `sudo pylorosctl list-keys <user>` shows which. |
  | `this account may not use the reader service.` | `supervisor=` | `Pyloros reader supervisor rejected caller authorization` | The calling process may not request this account (see [`docs/pam-binding-access.md`](docs/pam-binding-access.md)), or the supervisor socket is not owned by root. |
  | `the token was not accepted.` | `supervisor=` | `Pyloros reader supervisor did not accept the token` | Shown after the tap prompt: the tapped token is not enrolled for this account (`sudo pylorosctl list-keys <user>`), left the reader too early three times, or is not supported. The same message appears if the supervisor failed or restarted during the attempt. |
  | `the reader service is not working.` | `supervisor=` | `Cannot complete authentication with the Pyloros reader supervisor` | Shown without a tap prompt: the supervisor is not running, failed, or has a different version than the module; restart `pyloros-deadline.service`. |
  | `the token could not be read.` | local | `Cannot read a card using the configured PC/SC readers` | Direct local mode could not read the token: it left the reader too early each time, or it is not supported. |
  | *(no message)* | remote, local | `No Pyloros account binding for the user`, `Remote Pyloros mode requires a cryptographic key binding`, or `Legacy Pyloros card UID binding requires the allow_legacy_uid option` | The account has no binding, or a binding this mode does not accept. Authentication fails before any reader access. |
  | *(no message)* | all | `Invalid Pyloros PAM module options`, `Cannot verify the Pyloros account binding`, `Cannot load the Pyloros remote reader configuration`, or `Cannot show the Pyloros approval code to the user` | A wrong module line in `/etc/pam.d/`, an unreadable binding store, an invalid or unreadable `remote.conf` or client key (check with `pylorosctl doctor --remote-config`), or a PAM conversation that failed while showing the code (remote mode then refuses). |

  Every message starts with `Pyloros: `. The tap prompts are `Pyloros: request code <XXXX-XXXX> via reader <name> (<N>s). Tap your token only if the reader shows the same code, and hold it there until the result appears.` (remote) and `Pyloros: tap your token on the reader within <N>s and hold it there until the result appears.` (direct local and `supervisor=`). After a tap that was too short, direct local mode adds `Pyloros: the token could not be read. Lift it, tap it again and hold it there until the result appears.` The other modes wait for another tap without a message on the authenticating host. In the last 30 days of this host's client certificate, remote mode adds after a successful tap `Pyloros: this host's certificate expires on <YYYY-MM-DD>. Renew it before then, or the reader will refuse this host.`
- **Renewing certificates:** `pylorosctl doctor` warns 30 days before a certificate expires. The PAM module only knows about this host's client certificate, so check the certificate of the proxy with `doctor` on the reader host. You need `ca.key` from the offline storage, and it goes back there at the end. If a tap is required for `sudo`, open a root shell on the client host first and keep it until the last step has passed. After the certificate has expired, `sudo` cannot open that shell any more, so use the console or, on WSL, `wsl -u root`. To renew a client certificate:
  1. Issue it with the same name: `pylorosctl pki issue-client --force` with the options of the [setup](#1-bootstrap-a-private-mtls-13-pki-cross-platform).
  2. Add the new `allow_client` line to `proxy.conf`, next to the old one, and restart the proxy.
  3. Copy the new `client.pem` and `client.key` to `/etc/pyloros/remote/` on the client host, with the same `install` command as in the setup.
  4. Check it on the client host: `sudo pylorosctl doctor --remote-config /etc/pyloros/remote/remote.conf --connect`.
  5. Delete the old `allow_client` line, restart the proxy and repeat step 4.

  For the certificate of the proxy, run `pylorosctl pki issue-server --force` with the options of the setup, copy the new `server.pem` and `server.key` to the paths in `proxy.conf`, and restart the proxy. The clients need no change.
- **Uninstalling:** remove the Pyloros line from every file in `/etc/pam.d/`, then remove `/usr/local/lib/pyloros/`, `/usr/local/bin/pylorosctl`, `/etc/pyloros/`, and, once no PAM service uses them, the bindings in `/etc/security/pyloros/`.

## CLI reference

| Command | Platform | Purpose |
| --- | --- | --- |
| `pylorosctl --help` / `<command> --help` | All | Print the usage of all commands or of one (`-h` does the same) |
| `pylorosctl --version` / `-V` | All | Print compiled semantic version |
| `pylorosctl readers` / `uid` | All | List PC/SC readers and run redacted contactless UID diagnostic |
| `pylorosctl doctor [--proxy-config ...] [--remote-config ... [--connect]] [--reader ...]` | All | Offline check of PC/SC reader, TLS key permissions, CA chain, expiry, EKU, and exact DNS SAN; `--connect` also checks the connection to the proxy without a tap |
| `pylorosctl pki init-ca \| issue-server \| issue-client \| fingerprint` | All | Native EC P-256 private CA & mTLS certificate generation and SHA-256 fingerprinting |
| `pylorosctl piv export-key` | All | Export PIV slot `9E` P-256 public key PEM (read-only) |
| `pylorosctl emv export-key \| challenge \| prove \| verify` | All | Export EMV ICC RSA public key (`--print-kind`) and run offline EMV challenge/verify |
| `pylorosctl serve-proxy --config <proxy.conf> [--check-config]` | All | Stateless HTTPS mTLS 1.3 reader proxy with Conscious Request Approval and console Reject (`r`/`q`) |
| `pylorosctl remote check-config \| verify` | All | Validate `remote.conf` offline or run live end-to-end mTLS 1.3 proof verification without PAM/root |
| `pylorosctl enroll-key \| enroll-piv \| enroll` | Linux | Atomically enroll cryptographic token keys (`--add`, `--offline`) or legacy UID bindings |
| `pylorosctl list-keys <user>` / `revoke-key <user> (<prefix> \| --all)` | Linux | List canonical SHA-256 key fingerprints and atomically revoke one or all bindings |
| `pylorosctl serve-deadline --socket <path>` | Linux | Isolated PC/SC deadline supervisor for `pam_pyloros.so supervisor=`; run it as root |

Exit status `0` = success, `1` = operational/verification error, `2` = invalid arguments/usage.

## Official signed releases

Starting with 1.1.0, each release has two archives per platform: `pyloros_<version>_<os>_<arch>` with the CLI, and `libpyloros_<version>_<os>_<arch>` with the C library and its header. Starting with 1.3.0, Linux releases also include `pyloros-pam_<version>_linux_<arch>.tar.gz` (`linux_amd64` and `linux_arm64`) with `lib/pyloros/pam_pyloros.so` linked against the host distribution's shared `libpam.so.0`, `libpcsclite.so.1`, `libssl.so.3`, and `libcrypto.so.3` (Ubuntu 24.04 LTS / Debian 13+ ABI baseline).

Official release archives are published for `linux_amd64`, `linux_arm64`, `darwin_arm64` and `darwin_amd64` (Apple Developer ID signed & notarized), and `windows_amd64` (Certum Authenticode signed with embedded `Π`+NFC icon and `VS_VERSION_INFO`), accompanied by `checksums.txt` and a Sigstore Cosign bundle (`checksums.txt.sigstore.json`).

Verify the manifest signature with Cosign v3.1.4 or newer before extracting any archive:

```sh
cosign verify-blob \
  --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/mateusz-klatt/pyloros/\.github/workflows/release\.yml@refs/heads/master$' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  checksums.txt
sha256sum --check --strict --ignore-missing checksums.txt
```

See [`docs/release.md`](docs/release.md) for build-provenance attestation and platform signature verification (`codesign`/`spctl` on macOS, `Get-AuthenticodeSignature` on Windows).

## Build and install from source

### Ubuntu Linux

```sh
sudo apt install build-essential cmake pkg-config libpcsclite-dev libpam0g-dev libpam-modules libssl-dev pcscd pamtester
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
ctest --test-dir build --output-on-failure
sudo cmake --install build
```

`cmake --install` places `pylorosctl` in `/usr/local/bin/` and `pam_pyloros.so` in `/usr/local/lib/pyloros/`, the paths used by `examples/pam.d/` and `examples/systemd/`. Pass `-DPYLOROS_BUILD_PAM=OFF` to build `pylorosctl` on Linux without PAM development headers.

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

All CTest suites run as an unprivileged user without physical readers or host PAM changes. Configuring with tests enabled (`-DBUILD_TESTING=ON`, the default) requires Python 3 for the cross-platform `remote_client_no_pcsc` test; pass `-DBUILD_TESTING=OFF` to build only the production targets without Python 3. CI builds in Debug mode and enforces **100% GCC line coverage** (Linux and Windows), **100% Clang/LLVM source line and branch coverage** across Linux, Windows, and macOS, and **0 SonarQube Cloud findings or unreviewed security hotspots**. CI does not add warning flags; with `-Wall -Wextra`, an optimized GCC 15 build reports a few libstdc++ warnings in test sources.

## Documentation & security

- [Security Policy, Known Limitations & Pre-1.0.0 Review Summary](SECURITY.md)
- [Changelog](CHANGELOG.md)
- [Remote Reader Protocol & Architecture](docs/remote-reader.md)
- [Native Windows Reader Proxy Guide](examples/windows/README.md)
- [Dedicated NFC PIV Token Verification](docs/piv-verification.md)
- [Card Presentation & Freshness Model](docs/card-presentation.md)
- [Linux-PAM Deadline Supervisor](docs/pcsc-deadline.md)
- [PAM Binding-Store Access Model](docs/pam-binding-access.md)
- [Hardware Trial Checklist](docs/hardware-trial.md)
- [Operation-Bound Approval (Protocol 4)](docs/operation-binding.md)
- [Windows Hello and passkey research](docs/hello-and-passkeys.md) and [local WebAuthn experiment](examples/webauthn-lab/README.md)
- [Signed Release Pipeline & Verification](docs/release.md)
- [Third-Party Notices](THIRD_PARTY_NOTICES.md)

## Roadmap (`v1.1+`)

- **Pyloros Desktop:** Native C++ / Qt 6 / QML system-tray companion app (Windows, Linux, macOS) using the `Π`+NFC icon and the `ApprovalController` conscious-approval prompt with one-click Approve/Reject notifications.
- **Interactive CSR host pairing & key rotation:** Zero-key-transfer host onboarding (`pki create-csr` / `pki sign-csr`) and seamless allowlist rotation.
- **Reversible PAM management:** `pylorosctl pam enable/disable` with transactional backup and rollback.

## License

Apache License 2.0 — see [`LICENSE`](LICENSE), [`NOTICE`](NOTICE), and [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
