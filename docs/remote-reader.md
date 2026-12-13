# Remote reader pilot

The pilot connects a second Linux host to a shared reader over HTTPS with
mutual TLS. The client verifies a signature against a locally enrolled public
key, then returns the result to a private Linux-PAM service. The loopback
prototype in [#11](https://github.com/mateusz-klatt/pyloros/issues/11) exercises
the exchange with a simulated Ed25519 signer, a 32-byte challenge and a
five-second verification window. The hardware pilot requires the NFC PIV
check in [#12](https://github.com/mateusz-klatt/pyloros/issues/12), which also
determines the signature algorithm for the dedicated token.

## Host enrollment

- Configure the reader server's DNS name and a private trust anchor on the
  client. The client validates the certificate chain and matches the configured
  DNS name to a DNS subject alternative name. [RFC 9525](https://www.rfc-editor.org/rfc/rfc9525.html)
- Generate a key on each host. Have the administrator issue server and client
  certificates with their respective extended key usages, distribute the trust
  anchors out of band and keep each private key on the host that generated it. On the
  server, authorize only enrolled client certificates using a local allowlist
  of leaf certificate fingerprints. Replace the allowlist entry during
  certificate rotation and remove it when decommissioning a client. Close the
  client's active connections when withdrawing access.
- Use a full TLS 1.3 handshake with client authentication for the pilot.
  Disable session resumption and early data. The reader server terminates TLS
  and derives the client identity from the authenticated peer certificate.
  [RFC 8446](https://www.rfc-editor.org/rfc/rfc8446.html)

## Proof verification

Each PAM attempt creates a cryptographically random 32-byte challenge
with a deadline measured by the client's monotonic clock. The
client keeps the expected reader server, target local account, enrolled
public key and challenge in the pending attempt. The signer constructs a
versioned, Pyloros-specific authentication message from the challenge and
signs that message. Carry forward the loopback prototype's framing and
client-side verification rules, using the enrolled token's signature profile.

The client uses the public key for the target local account and verifies the
signature against the original challenge and format version after checking
the server identity. It atomically consumes the pending attempt when taking
its response for verification. A timeout, connection failure or rejected
response ends the attempt. A later attempt generates a fresh challenge.
Client certificate authorization controls access to the reader. The bound
hardware key determines whether the local account can authenticate.

The hardware pilot uses the PIV profile. The four-byte EMV challenge and
local CDA/fDDA proof format serve the offline demo. The remote proof endpoint
accepts only the pilot's challenge/signature format.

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
  account bindings. Keep the enrolled verification key on the client and
  verify the caller's access to it under
  [#18](https://github.com/mateusz-klatt/pyloros/issues/18).
- Check successful authentication and rejection of an untrusted or
  unenrolled client, a mismatched server name, an expired certificate,
  a tampered proof, a wrong key, and a late or duplicate response.
- Exercise an already-present card, two overlapping requests, reader
  disappearance, and timeout while the reader worker still holds the device.
  Use simulated reader states before repeating the successful flow with the
  dedicated NFC PIV token.
- Check that logs record outcomes without challenges, proofs or card data.

## Run the simulated mTLS prototype

Run the standalone mTLS TLS 1.3 prototype with Python 3 and the `cryptography`
package (`python3-cryptography` on Ubuntu). It uses a private ephemeral CA,
simulated PIV P-256 signing, and simulated reader states without touching
physical readers or host PAM configuration.

```sh
python3 -B examples/remote-reader/remote_reader.py
python3 -B examples/remote-reader/test_remote_reader.py -v
```
