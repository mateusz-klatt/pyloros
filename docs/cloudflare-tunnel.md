# Remote transport over Cloudflare Tunnel (TCP passthrough)

When the remote client cannot reach `pylorosctl serve-proxy` directly over a LAN
or private VPN, a **Cloudflare Tunnel raw TCP route** lets the reader host keep
`serve-proxy` bound strictly to `127.0.0.1:8443` with no public IP exposure or
inbound port forwarding while preserving Pyloros's single end-to-end mTLS 1.3
session.

> **Do not terminate TLS at Cloudflare or an HTTP reverse proxy.**
> Pyloros authenticates the client with its leaf TLS certificate and derives
> the channel-bound comparison code (`XXXX-XXXX`) from the negotiated TLS 1.3
> session (`SSL_export_keying_material`, RFC 8446 §7.5) and the 32-byte
> challenge. Any TLS-terminating HTTP proxy in the path breaks client
> certificate authentication and produces mismatched comparison codes.

## How the transport works

```text
client (pylorosctl / pam_pyloros)
  ── mTLS 1.3 to 127.0.0.1:18443 ──► cloudflared access tcp (client host)
                                           │
                                    Cloudflare Tunnel (raw TCP passthrough)
                                           │
  ◄─ mTLS 1.3 on 127.0.0.1:8443 ─── cloudflared tunnel (reader host)
serve-proxy (PC/SC reader)
```

Cloudflare carries encrypted TCP bytes only. Inside the tunnel:

- The client still opens one **end-to-end TLS 1.3 mTLS session** directly to
  `serve-proxy`.
- The client validates the proxy server certificate chain against its private
  CA and matches `server_dns_name` strictly against a DNS SAN (no wildcards,
  RFC 9525).
- `serve-proxy` validates the client leaf certificate against its private CA
  and its `allow_client` SHA-256 allowlist, and checks `expected_host_header`.
- Both ends independently derive the same `XXXX-XXXX` comparison code from the
  TLS 1.3 session exporter and the fresh 32-byte challenge.

### Trust model

Cloudflare — and any party controlling the tunnel account or the DNS record for
`reader.example.net` — is treated as an **untrusted network path**. It cannot
decrypt or forge the mTLS exchange, and any alteration is detected and aborts
the session (protected by the private CA, exact `server_dns_name` DNS SAN
match, and `allow_client` allowlist), but it **can deny service** and **observe
metadata** including connection timing, client source IP addresses reaching
Cloudflare, and the TLS SNI hostname. A Cloudflare Access Service Token is an
additional edge gate only; it does **not** replace Pyloros mTLS or
`allow_client`.

## Reader host configuration (`serve-proxy` + `cloudflared`)

1. Bind `serve-proxy` to loopback only in `proxy.conf` (see
   [remote-reader.md](remote-reader.md#run-the-c20-stateless-https-mtls-proxy)):

   ```ini
   listen_host = 127.0.0.1
   listen_port = 8443
   expected_host_header = reader.example.net:8443
   ca_cert = /etc/pyloros/ca.pem
   server_cert = /etc/pyloros/server.pem
   server_key = /etc/pyloros/server.key
   allow_client = <64-hex-sha256-of-client-leaf-cert> workstation-a
   max_connections = 8
   handshake_timeout_ms = 5000
   request_timeout_ms = 15000
   ```

   Ensure the server certificate includes `DNS:reader.example.net` in its
   Subject Alternative Name extension (`serverAuth` EKU).

2. Configure a **dedicated** `cloudflared` tunnel on the reader host with a raw
   TCP route forwarding `reader.example.net` to `tcp://127.0.0.1:8443`. Do not
   reuse a tunnel shared with unrelated services, and keep the tunnel connector
   credentials strictly on the reader host.

3. Validate and start `serve-proxy`:

   ```sh
   pylorosctl doctor --proxy-config /etc/pyloros/proxy.conf
   pylorosctl serve-proxy --config /etc/pyloros/proxy.conf --check-config
   pylorosctl serve-proxy --config /etc/pyloros/proxy.conf
   ```

## Client host configuration (`cloudflared access tcp` + `remote.conf`)

1. Start a local TCP listener on the client host pointing at the tunnel
   hostname:

   ```sh
   cloudflared access tcp \
     --hostname reader.example.net \
     --url 127.0.0.1:18443
   ```

   When the route is gated by Cloudflare Access with a Service Token (strongly
   recommended for production; see [Known limitations](#known-limitations)),
   supply your Cloudflare Access Service Token credentials to `cloudflared
   access tcp` (via its Service Token flags or environment variables, without
   storing credentials in shell history or repository files).

2. Point `connect_host` and `port` in `remote.conf` at the local listener
   (`127.0.0.1:18443`) while keeping `server_dns_name` and `host_header` set to
   the proxy's certificate identity and expected HTTP `Host` header:

   ```ini
   connect_host = 127.0.0.1
   port = 18443
   server_dns_name = reader.example.net
   host_header = reader.example.net:8443
   ca_cert = /etc/pyloros/remote/ca.pem
   client_cert = /etc/pyloros/remote/client.pem
   client_key = /etc/pyloros/remote/client.key
   timeout_ms = 22000
   ```

3. Validate the configuration offline and run a live verification:

   ```sh
   pylorosctl remote check-config --config /etc/pyloros/remote/remote.conf
   pylorosctl remote verify \
     --config /etc/pyloros/remote/remote.conf \
     --key piv-p256:/path/to/alice-piv.pem
   ```

   Confirm that the `XXXX-XXXX` comparison code displayed on the client matches
   the code and `[<alias>]` label shown on the `serve-proxy` console before
   presenting the hardware token.

## Known limitations

### 1. Shared pre-authentication handshake limit (`127.0.0.1`, 2 slots)

Before verifying a client certificate, `serve-proxy` limits concurrent
pre-authentication TLS handshakes to **2 connections per source IPv4 address**
(or IPv6 `/64`), each bounded by `handshake_timeout_ms` (`5000 ms` by default).

Because `cloudflared` connects locally to `127.0.0.1:8443`, **every tunneled
connection arrives from `127.0.0.1` and shares the same 2 pre-auth slots**. If
the hostname is exposed without edge access control, any party that knows
`reader.example.net` can open unauthenticated TCP/TLS connections and exhaust
both slots, blocking legitimate authentications. In addition, both local
loopback listeners (`127.0.0.1:18443` on the client host and `127.0.0.1:8443`
on the reader host) are reachable by any local process or user on those hosts;
local callers cannot authenticate without an enrolled client private key, but
they can still occupy both pre-authentication slots. On a multi-user client
host, restrict the `cloudflared access tcp` listener and its Cloudflare Access
Service Token credentials to the account that uses Pyloros.

**Recommendation before production use:** Protect the TCP route with
**Cloudflare Access** and require a **Service Token** (with no unauthenticated
bypass) so unauthorized connections are rejected at the Cloudflare edge before
they reach `cloudflared` and `127.0.0.1:8443`. This **narrows** the pre-auth
denial-of-service surface to holders of that Service Token rather than
eliminating it completely, because all authorized tunneled callers still share
`127.0.0.1`. When the route is not protected by Cloudflare Access, run the
`cloudflared` tunnel and `serve-proxy` only while actively needed and stop them
afterward.

### 2. Loopback peer IP in logs and proxy console (`127.0.0.1`)

Every socket arriving at `serve-proxy` through `cloudflared` has source address
`127.0.0.1`. Any peer IP recorded in proxy or host logs, OS socket inspection,
or local console context is therefore always `127.0.0.1`.

Client identity and audit attribution on the `serve-proxy` console (`Approval
requested: [<alias>]`, `Busy`, `Rejected before reservation`) come **solely
from the mTLS client certificate alias** configured via `allow_client`. Assign
a unique client certificate and descriptive alias to every client host or
workflow; never share one client certificate across multiple callers.

### 3. CI runner precautions (for example, GitHub Actions)

When connecting to `serve-proxy` over this transport from an automated CI
runner:

- **Dedicated short-lived client certificate:** Issue a separate client
  certificate solely for the CI workflow with a **short validity period** and
  its own distinct `allow_client` entry on `serve-proxy`. Never reuse a host
  Linux-PAM or SSH client certificate in CI.
- **Protected CI environment secrets only:** Store the CI client private key
  (and any Cloudflare Access Service Token) **only in a protected CI
  environment with required reviewers** (and administrator bypass disabled),
  never as repository-wide secrets accessible to untrusted pull requests.
- **No tunnel connector token on the runner:** Never place the `cloudflared`
  tunnel connector token (`cloudflared tunnel run` credential) in CI secrets.
  The runner only runs `cloudflared access tcp` as a client.
- **Transport proof vs. artifact binding:** This setup covers encrypted
  transport to the reader proxy. `pylorosctl remote verify` proves fresh token
  possession over mTLS; by itself it does **not** bind approval to a commit
  SHA, release tag, or package SHA-256 digest (see
  [`SECURITY.md`](../SECURITY.md#known-limitations)).

### 4. Availability and emergency access for Linux-PAM

Authentication over this transport depends on `cloudflared` running on both the
reader host and the client host, as well as the external Cloudflare service.
When using this transport with `pam_pyloros.so`, always keep an independent
emergency access path (as described in the rollout guidance in
[`README.md`](../README.md)) so a tunnel or external service outage cannot lock
out the account.
