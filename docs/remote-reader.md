# Remote reader

Remote mode connects a second Linux host (for example, running `sudo` through
Linux-PAM) to a shared NFC reader over HTTPS with mutual TLS. The reader
server acts as a stateless, authenticated proxy between the physical NFC
reader and the remote verifier: it holds no user bindings and makes no
authentication decisions. The remote client verifies each returned proof
locally against the public key(s) enrolled for the target Unix account.

## Host enrollment

- Configure the reader server's DNS name and a private trust anchor on the
  client. The client validates the certificate chain and matches the configured
  DNS name strictly to a DNS subject alternative name without wildcards.
  [RFC 9525](https://www.rfc-editor.org/rfc/rfc9525.html)
- Generate a key on each host. Have the administrator issue server and client
  certificates with their respective extended key usages (`serverAuth` /
  `clientAuth`), distribute the trust anchors out of band and keep each private
  key on the host that generated it. On the server, authorize only enrolled
  client certificates using a local allowlist of leaf certificate SHA-256
  fingerprints. Replace the allowlist entry during certificate rotation and
  remove it when decommissioning a client. Close the client's active
  connections when withdrawing access.
- Use a full TLS 1.3 handshake with client authentication for every connection.
  Disable session resumption, session tickets and early data. The reader
  server terminates TLS and derives the client identity from the authenticated
  peer certificate. [RFC 8446](https://www.rfc-editor.org/rfc/rfc8446.html)

## Proof verification and supported tokens

Each PAM attempt creates a cryptographically random 32-byte challenge with a
deadline measured by the client's monotonic clock. The client keeps the
expected reader server, target local account, enrolled public key(s) and
challenge in the pending attempt.

A local account may enroll one or more cryptographic public keys across the
supported NFC token profiles. For example, the same account can use a
YubiKey PIV token, a Mastercard payment implant or a Visa card. Both the
client and the proxy must allow the profile of the token the user presents.

- **`piv-p256`** (dedicated PIV token, slot `9E`, ECDSA P-256): signs the
  SHA-256 digest of the 62-byte versioned message
  `"Pyloros PIV authentication v1\0" || challenge_32` and returns the raw
  ASN.1 DER ECDSA signature (`<= 72` bytes).
- **`emv-mastercard-cda`** (Mastercard CDA, including Walletmor implants):
  derives a 4-byte EMV Unpredictable Number (`9F37`) deterministically from the
  32-byte client challenge as
  `SHA-256("Pyloros EMV authentication v1\0" || challenge_32)[0..4]`, runs a
  zero-amount CDA `GENERATE AC` without requiring CA keys on the proxy, and
  returns the raw `9F4B` RSA signature (`128..256` bytes).
- **`emv-visa-fdda`** (Visa qVSDC fDDA v1): derives the same 4-byte EMV
  Unpredictable Number from the 32-byte challenge without requiring CA keys on
  the proxy, and returns the raw `9F4B` RSA signature (`128..256` bytes) plus
  tag `9F69` Card Authentication Related Data (`5..16` bytes).

On `/v1/pyloros/challenge`, the client posts the 32-byte challenge as
`application/octet-stream`. The proxy tries `SELECT PIV` first. Once PIV is
selected, a slot error or a denied profile ends the attempt. If PIV is absent
and EMV is allowed, the proxy uses PPSE to identify the EMV profile in the
same card session. A successful response contains the following fields.

- `X-Pyloros-Token-Kind`: `piv-p256`, `emv-mastercard-cda`, or `emv-visa-fdda`.
- `X-Pyloros-Card-Auth-Data`: lowercase hex bytes of tag `9F69` (present only
  for `emv-visa-fdda`; rejected for other token kinds).
- Body (`application/octet-stream`): the raw signature bytes (zero PAN or
  cardholder records).

The client checks the server identity and verifies the returned proof locally
with OpenSSL against the target account's enrolled public key(s) matching
`X-Pyloros-Token-Kind` (never falling back to card UID matching). It
atomically consumes the pending attempt when taking its response for
verification. A timeout, connection failure or rejected response ends the
attempt, and a later attempt generates a fresh challenge. Client certificate
authorization controls access to the reader; the bound hardware key(s) on the
client determine whether the local account can authenticate.

EMV payment tokens rely on a 32-bit Unpredictable Number and legacy EMV RSA
with SHA-1 recovery (`src/emv_legacy_digest.cpp`), and increment their on-card
transaction counter (`9F36`). Treat EMV tokens as a possession factor paired
with single-use short-lived challenges and the account password (`pam_unix.so`),
and prefer `piv-p256` (256-bit challenge, SHA-256, ECDSA P-256 on unaffected
firmware `>= 5.7.0`) where dedicated hardware tokens are deployed.

## Restrict token profiles on the proxy

Starting with 1.1, set `allowed_token_kinds` once in `proxy.conf` to restrict
every authorized client of that proxy. Omit it to keep all three profiles
enabled. To accept only PIV tokens, set `allowed_token_kinds = piv-p256`.
For multiple profiles, keep the order `piv-p256,emv-mastercard-cda,emv-visa-fdda`
and omit the names you want to exclude. Empty lists, duplicate or unknown
names, out-of-order entries and spaces inside the list fail configuration
validation. This setting is invalid in the client's `remote.conf`.

The remote mode of `pam_pyloros.so` uses protocol 2. It sends no profile
list, so the proxy enforces its own list. A tap with an excluded profile ends
with the existing HTTP 502 signing failure.

The SDKs and, since 1.3, `pylorosctl remote verify` use
[protocol 3](c-abi.md#protocol-3-and-migration) and send a
canonical `X-Pyloros-Token-Kinds` list. The proxy accepts only profiles on
both lists. If the intersection is empty, the proxy returns HTTP 422 before
reserving the reader. If the reader detects an excluded profile after
reservation, the proxy returns HTTP 422 before requesting a PIV signature
or starting EMV transaction processing. Both denials include
`X-Pyloros-Protocol: 3`. SDK clients must not retry with protocol 2.

The proxy also accepts [protocol 4](operation-binding.md#request). It applies
the same profile policy and requires a canonical `X-Pyloros-Operation` header.
Before reserving the reader, it rejects malformed descriptions and protocol
2 or 3 requests carrying this header with HTTP 400. For protocol 4 the proxy
binds the description to the request nonce and uses the resulting challenge
for both the comparison code and the token signature. The interim response,
the proof and both kinds of profile denial carry `X-Pyloros-Protocol: 4`.
The shipped PAM module, CLI and SDKs still send their existing requests.

## Reader behavior

Allow one operation per physical reader and return a busy result for a
concurrent request. Keep the reservation until the underlying operation
finishes or its worker is confirmed stopped and the reader backend is
confirmed available again. Reject malformed or oversized requests before
reserving the reader, and cap the number of open connections and their
handshake and request lifetimes. The client deadline includes connect,
handshake, request and response. Track cancellation and worker cleanup in
[#13](https://github.com/mateusz-klatt/pyloros/issues/13) and
[pcsc-deadline.md](pcsc-deadline.md).

Require a presentation observed after the request
reserves the reader. If a card is already present, wait for removal followed
by presentation within the operation deadline. Fail the current request
if the reader disappears. The next request can use the reader after it
becomes available again. Treat the observed state transition as a reader
event. Define any stronger user-presence requirement in
[#17](https://github.com/mateusz-klatt/pyloros/issues/17).

### Shutdown and card-exchange recovery

Stopping `RemoteReaderServer` (or `pylorosctl serve-proxy`) joins active
connection workers synchronously so borrowed allowlist, controller, and reader
state stay valid for the full lifetime of each worker:

- **Idle or TLS/HTTP I/O:** `accept_poll_interval` (default `50 ms`) and the
  socket poll slice (`50 ms`) act as cancellation-check intervals for the accept
  loop and socket I/O waits.
- **Waiting for a card tap:** `poll_slice` (default `250 ms`) acts as the
  cancellation-check interval inside `PilotReader`, which checks stop,
  disconnect, rejection, and deadline conditions between status-poll slices.
- **Multi-APDU card exchange in progress:** Before admitting each APDU inside
  the card session, `PilotReader` probes the transport outside its lock, then
  acquires `PilotReader`'s lock to check the request deadline, `cleaning_up`
  phase, and the atomic operator-rejection flag (`cancel_flag`) together, and
  checks again before committing the final proof (failing closed if the
  disconnect probe throws or `poll`/`WSAPoll` returns a socket error). Once
  that pre-APDU check observes `signing` and releases the lock, that single
  APDU counts as in flight (no lock is held across PC/SC calls). Operator
  rejection (`ApprovalController::reject_active` / `reject_request`) sets the
  atomic `rejected` flag under `ApprovalController`'s lock, releases that lock,
  and disconnects `PilotReader`, so no APDU whose admission check runs
  afterward is dispatched (avoiding extra PC/SC delays and unnecessary EMV
  `GENERATE AC` transaction-counter increments), any signature returned by an
  already in-flight final APDU — or even a rejection accepted right after
  `PilotReader` completes signing before controller finalization — suppresses
  the proof (`403`) and preserves `post_cancel_cooldown`.
- **Single stalled PC/SC driver call (`SCardConnect` / `SCardTransmit`):**
  PC/SC APIs (`WinSCard`, `pcsc-lite`, `PCSC.framework`) cannot interrupt an
  in-flight `SCardTransmit` via `SCardCancel`, so an in-process stop waits for
  that single call and synchronous PC/SC teardown (`SCardDisconnect` and
  `SCardReleaseContext`) to return. Unlike local Linux-PAM (where
  `pam_pyloros.so` runs inside `sudo` and uses
  [`pylorosctl serve-deadline`](pcsc-deadline.md) to isolate PC/SC in a killable
  child process), `pylorosctl serve-proxy` already runs as a separate,
  unprivileged daemon while remote PAM and SDK clients enforce their own
  independent `timeout_ms`. External supervision bounds recovery from a
  permanently hung PC/SC driver: `Pyloros.Tray` sends `{"type":"shutdown"}` and
  closes the command pipe, waits a grace period of **3 seconds** in `StopAsync`
  (or **2 seconds** during supervisor disposal) before attempting
  `Kill(entireProcessTree: true)`, and then waits for process exit;
  `examples/systemd/pyloros-proxy.service` sets `TimeoutStopSec=10s`. After a
  forced termination, the OS PC/SC service may still finish the driver call
  before accepting a new exclusive connection.

## Acceptance checks

- Use two Linux hosts, a private CA, and a private PAM service with synthetic
  account bindings. Keep the enrolled verification key(s) on the client and
  verify the caller's access to them under
  [#18](https://github.com/mateusz-klatt/pyloros/issues/18).
- Check successful authentication across enrolled `piv-p256`,
  `emv-mastercard-cda`, and `emv-visa-fdda` tokens, and rejection of an
  untrusted or unenrolled client, a mismatched or wildcard server name, an
  expired certificate, a tampered proof, a wrong key or mismatched token kind,
  and a late or duplicate response.
- Exercise an already-present card, two overlapping requests, reader
  disappearance, and timeout while the reader worker still holds the device.
  Use simulated reader states before repeating the successful flow with
  physical tokens.
- Check that logs record outcomes without challenges, proofs, PANs or card data.

## Conscious request approval (TLS 1.3 comparison codes & operator reject)

Before presenting a contactless token or hand implant, the operator must be able to see
**which enrolled host** is requesting approval and reject unexpected prompts:

- **Channel-bound comparison code (`XXXX-XXXX`):** Both the remote client and the reader
  proxy independently export 5 bytes via RFC 8446 §7.5 `SSL_export_keying_material` using
  label `"EXPORTER-pyloros-approval-v1"` and the full 32-byte challenge as the explicit
  exporter context (`use_context = 1`), formatting the 40 bits as Crockford Base32
  `XXXX-XXXX`. The code is derived from the negotiated TLS 1.3 session and the
  challenge; it is never sent over the wire.
- **Reservation confirmation:** The client sets `X-Pyloros-Protocol` to `2`,
  `3` or `4`. Protocols 3 and 4 also require the token profile list.
  Once the request has reserved the reader, the proxy sends an interim
  `HTTP/1.1 102 Processing` response with `X-Pyloros-Reserved: 1` and
  `X-Pyloros-Remaining-Ms`, then the final response. The proxy returns
  `426 Upgrade Required` for a missing or unsupported protocol version and
  `400 Bad Request` for a missing or invalid required profile list. The client
  rejects a `200 OK` that did not follow a `102`. Upgrade the proxy,
  `pam_pyloros.so`, and `pylorosctl` on the client hosts together.
- **Client terminal (`remote verify` and `pam_pyloros.so`):** Displays the reader's DNS
  name, the comparison code, and the remaining TTL only after the `102` response, so a
  busy reader (`409`), a pre-reservation rejection (`403`), or a pre-reservation timeout
  shows no tap prompt. PAM shows
  the prompt with `PAM_TEXT_INFO` even when the application sets `PAM_SILENT` (`sudo`
  does by default), and fails closed if there is no conversation function or it reports an error (it cannot detect an application that queues or drops the message). `pam_syslog`
  remains static and secret-free.
- **Proxy console (`serve-proxy` + `ApprovalController`):** After
  `PilotReader::SignRequest::on_reserved` confirms the reservation, the prompt shows
  the authorized host, comparison code, remaining time, protocol version and
  effective profile list. A PIV-only SDK prompt begins with
  `Approval requested: [<authorized_host>] code XXXX-XXXX (<N>s) [protocol v3, profiles piv-p256]`.
  The next bracket shows the service and account for protocol 4, plus
  the requester and terminal when provided. Protocols 2 and 3 show
  `[operation not stated]`. A `sudo` request identifies the authentication
  step only. It does not describe the command or its target account.
  A parallel request from another host receives HTTP `409 Conflict` (`busy`) without
  disturbing the active prompt. Typing `r` or `reject` (+ Enter) cancels the reservation
  of the request on the console and always ends it with fail-closed HTTP `403 Forbidden`.
  If no token was tapped yet, the card is never contacted; if it was, the card may have
  been used, but the signature is discarded. After every reservation that did not end
  with a signature (rejection, expiry, disconnect, failed read), the reader accepts no
  new reservation for 2 seconds, so a late tap cannot satisfy someone else's request. Typing `q` or `quit`
  (+ Enter) stops the proxy.
- **Pre-authentication limit:** Before the client certificate is checked, the proxy
  allows 2 connections per IPv4 address or IPv6 /64 (fixed), and the TLS handshake
  must finish within `handshake_timeout_ms` (5000 ms by default). Hosts in one IPv6 /64, including all link-local addresses on a
  segment, share the limit. It limits resources and is not access control: restrict
  the port with a firewall.

## Supervise the proxy with a desktop application

Pyloros.Tray starts the proxy through redirected pipes using
`pylorosctl serve-proxy --config <proxy.conf> --approval-mode jsonl --jsonl-events 2`.
In this mode, stdout carries UTF-8 JSON Lines and startup and connection
diagnostics go to stderr. The default `--approval-mode console` keeps the
interactive operator prompt.

The proxy emits `ready` with `listen`, then `requested` with `id`, `client`,
`code` and `remaining_ms` for each reservation. Send
`{"type":"displayed","id":1}` only after displaying that request's
comparison code, substituting the current request ID. The proxy checks the
reader again after this acknowledgement. A token already present at that
point must be lifted and tapped again.

A view that can verify and show the operation may select `--jsonl-events 3`.
With events 1 or 2 the proxy refuses protocol 4 with HTTP 426 before
reservation. With events 3 every `requested` event includes `protocol`.
Protocols 2 and 3 still use the plain `displayed` acknowledgement above.
For protocol 4, check the `op` fields and recompute `op_digest` as described
in the [display contract](operation-binding.md#jsonl-mode). Only after a
match, show the fields and send the digest you computed in
`{"type":"displayed","id":1,"op_digest":"<64 lowercase hex characters>"}`.
Keep the command fields in the order shown (`type`, `id`, then `op_digest`
when required). The proxy ignores malformed commands and other field orders
and keeps waiting until the deadline. On a mismatch, reject the request
without showing its fields. A missing, unexpected or incorrect digest in a
`displayed` command cancels the request with HTTP 403 before the token can
sign.

Send `{"type":"reject","id":1}` to cancel the matching request, or
`{"type":"shutdown"}` to stop the proxy. A request cancelled before it is
displayed still produces `requested`, followed by `rejected`. Use one object per line, up to 4096
bytes. A closed command pipe cancels the outstanding reservation and stops
the proxy. Without a display acknowledgement, the existing request
deadline still applies. The reservation also ends when the client disconnects.

Keep reading stdout and stderr. If stdout stays blocked for 5 seconds, or a
write to it fails, the proxy cancels the outstanding reservation and exits
with status 1. A blocked stderr only loses diagnostics; it does not stop
the proxy.

The proxy also emits `approved`, `rejected`, `expired`, and `failed` with
`id` and `client`, and `busy` with only `client`, at most once every 5 seconds
per client. Comparison codes are sent
only in `requested` events.

A `failed` event can also have a `reason`, for example
`card removed during exchange`. If the reader reported an error, `pcsc` holds
its PC/SC status, for example `0x80100016`. Both only help to find the cause.
Show them as text and do not decide anything by them.

If the token leaves the reader too early, the request stays open for another
tap (see [card presentation](card-presentation.md)). With `--jsonl-events 2` or `3`
the proxy reports this as `tap_again`, with `id`, `client`, `remaining_ms` and,
if known, `reason` and `pcsc`. The view can then ask the user to lift the token
and tap it again. It sends no command for this event. Without the option the
proxy writes only the events above, because `Pyloros.Tray` 1.3.2 and older stop
the proxy on an event they do not know. The next event for the request is then
its result.

## Run the C++20 stateless HTTPS mTLS proxy

The C++20 stack provides:

- `pyloros_pki` (`include/pyloros/pki.hpp`, `src/pki.cpp`, `src/pki_cli.cpp`):
  cross-platform EC P-256 private CA and exact-DNS-SAN server/client certificate issuance (`pylorosctl pki`).
- `pyloros_remote_reader` (`include/pyloros/remote_reader.hpp`, `src/remote_reader.cpp`):
  TLS 1.3 mTLS framing, strict RFC 9525 DNS SAN verification (`NO_WILDCARDS | NEVER_CHECK_SUBJECT`), constant-time `ClientAllowlist`, `cleanse_credentials`, and multi-key `PendingAttempt`.
- `pyloros_remote_config` (`include/pyloros/remote_config.hpp`, `src/remote_config.cpp`):
  strict bounded parsers for `proxy.conf` and `remote.conf`, POSIX `O_NOFOLLOW`/`KeyFilePolicy` (`0640`/`0600`) enforcement, and allowlist population.
- `pyloros_pilot_reader` (`include/pyloros/pilot_reader.hpp`, `src/pilot_reader.cpp`):
  fresh-presentation coordinator bridging `watch_reader_status`, `with_card`, `on_reserved` hooks, and multi-token auto-detection (`piv-p256`, `emv-mastercard-cda`, `emv-visa-fdda`).
- `pyloros_remote_transport` (`include/pyloros/remote_transport.hpp`, `src/remote_transport.cpp`):
  cross-platform (POSIX + Winsock2) TLS 1.3 TCP client, stateless `RemoteReaderServer`, and `ApprovalController` with RFC 8446 §7.5 comparison codes.
- `pylorosctl serve-proxy`, `pylorosctl remote check-config|verify`, and `pylorosctl doctor`:
  stateless proxy daemon, unprivileged live mTLS verification, and offline PKI/config/reader diagnostics.

On the client, set `connect_host` in `remote.conf` to an IP address or to a name that
resolves to a single address. Setting `timeout_ms` shorter than the proxy's
`request_timeout_ms` (for example `22000` against a `60000` proxy timeout used
for interactive tray or CI approvals) is supported: once the proxy confirms the
reservation (`HTTP 102 Processing`), a client-side `timeout_ms` expiry is
reported by PAM as `Pyloros: no token was presented in time.` rather than an
unreachable reader, and closing the connection releases the reader on the proxy.
To reach a loopback-only `serve-proxy` without exposing a
public IP or opening inbound firewall ports, see
[Remote transport over Cloudflare Tunnel (TCP passthrough)](cloudflare-tunnel.md)
for the `cloudflared access tcp` configuration and its shared pre-auth limit,
loopback peer-IP, and CI precautions.

Example `proxy.conf` (see also [`examples/config/proxy.conf.example`](../examples/config/proxy.conf.example), [`examples/systemd/pyloros-proxy.service`](../examples/systemd/pyloros-proxy.service), and [`examples/windows/`](../examples/windows/README.md)):

```ini
# Bind to loopback by default; switch to a private LAN or VPN address when serving remote hosts.
listen_host = 127.0.0.1
listen_port = 8443
expected_host_header = reader.home.internal:8443
# Optional: pin one exact PC/SC reader name (omit to require a single contactless reader)
# reader = ACS ACR1252 1S CL Reader PICC 0
# Optional in 1.1 and later. Uncomment to allow only PIV.
# allowed_token_kinds = piv-p256
ca_cert = /etc/pyloros/ca.pem
server_cert = /etc/pyloros/server.pem
server_key = /etc/pyloros/server.key
allow_client = <64-hex-sha256-of-client-leaf-cert> workstation-a
max_connections = 8
handshake_timeout_ms = 5000
request_timeout_ms = 15000
poll_slice_ms = 250
```

`max_connections` limits how many connections the proxy handles at the same
time. It closes any further connection without an answer. A client with a
certificate from your CA but without an `allow_client` entry gets HTTP 403, and
can then hold one of these connections for up to one second. To stop a client
from connecting at all, do not issue it a certificate from this CA.

Validate configuration offline before starting the service, then run the proxy:

```sh
pylorosctl doctor --proxy-config /etc/pyloros/proxy.conf
pylorosctl serve-proxy --config /etc/pyloros/proxy.conf --check-config
pylorosctl serve-proxy --config /etc/pyloros/proxy.conf
```

Then check the connection from the client, without a tap:

```sh
sudo pylorosctl doctor --remote-config /etc/pyloros/remote/remote.conf --connect
```

This connects like a login, verifies the certificate and the name of the proxy,
and sends a request with `X-Pyloros-Protocol: probe`. No proxy may ever support
this version. Every proxy since 1.0 refuses it with HTTP 426 before it reserves
the reader, but only after it has checked the client certificate and the Host
header. So HTTP 426 means that the proxy accepts this client. HTTP 403 means that
the client certificate has no `allow_client` line, and HTTP 400 that `host_header`
differs from `expected_host_header`. The check does not test the reader, and
nobody sees an approval prompt. It does not compare versions either: a proxy that
is too old for this client passes it, and only a real request then ends with HTTP 426.
The proxy prints a line for the check, but not again within 5 seconds:
`Rejected before reservation: [<host-alias>] HTTP 426 (Unsupported protocol version).`

All C++20 unit and loopback integration tests (`pki_cli`, `doctor_cli`, `remote_reader_mtls`, `remote_config`, `pilot_reader`, `remote_transport_mtls`, `proxy_cli`, `remote_cli`, `token_crypto`) run under CTest on Linux, Windows and macOS without touching physical readers or host PAM configuration.

## Run the simulated Python mTLS prototype

The standalone Python mTLS TLS 1.3 prototype also runs with Python 3 and the
`cryptography` package (`python3-cryptography` on Ubuntu) without touching
physical readers or host PAM configuration:

```sh
python3 -B examples/remote-reader/remote_reader.py
python3 -B examples/remote-reader/test_remote_reader.py -v
```
