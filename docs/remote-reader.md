# Remote reader pilot

The pilot connects a second Linux host (for example, running `sudo` through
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
- Use a full TLS 1.3 handshake with client authentication for the pilot.
  Disable session resumption, session tickets and early data. The reader
  server terminates TLS and derives the client identity from the authenticated
  peer certificate. [RFC 8446](https://www.rfc-editor.org/rfc/rfc8446.html)

## Proof verification and supported tokens

Each PAM attempt creates a cryptographically random 32-byte challenge with a
deadline measured by the client's monotonic clock. The client keeps the
expected reader server, target local account, enrolled public key(s) and
challenge in the pending attempt.

A local account may enroll one or more cryptographic public keys across all
supported NFC token profiles so the user can tap any enrolled token
interchangeably (for example, a Mastercard payment implant such as Walletmor,
a YubiKey PIV token, or a Visa card used as a hardware signer):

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
`application/octet-stream`. The proxy auto-detects the tapped token in one
card session (`SELECT PIV` first, failing closed on PIV slot errors without
falling back to EMV; otherwise EMV PPSE -> Mastercard CDA or Visa fDDA) and
responds with:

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

For the hardware pilot, require a presentation observed after the request
reserves the reader. If a card is already present, wait for removal followed
by presentation within the operation deadline. Fail the current request
if the reader disappears. The next request can use the reader after it
becomes available again. Treat the observed state transition as a reader
event. Define any stronger user-presence requirement in
[#17](https://github.com/mateusz-klatt/pyloros/issues/17).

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

## Run the simulated mTLS prototype

The C++20 mTLS 1.3 protocol library (`pyloros_remote_reader` in
`include/pyloros/remote_reader.hpp` and `src/remote_reader.cpp`) and the
multi-token signer/verifier (`pyloros_token` in `include/pyloros/token.hpp`
and `src/token.cpp`) run under CTest (`remote_reader_mtls` and `token_crypto`)
on Linux, Windows and macOS.

The standalone Python mTLS TLS 1.3 prototype also runs with Python 3 and the
`cryptography` package (`python3-cryptography` on Ubuntu) without touching
physical readers or host PAM configuration:

```sh
python3 -B examples/remote-reader/remote_reader.py
python3 -B examples/remote-reader/test_remote_reader.py -v
```
