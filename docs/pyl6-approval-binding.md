# Operation-bound approval design decisions (PYL-6)

Status: **design record (not yet implemented)** — records the architectural
decisions taken on 15 December 2026 (`PYL-6`) so the requirements and scope
boundaries remain documented in the repository (tracked in
[`mateusz-klatt/pyloros#145`](https://github.com/mateusz-klatt/pyloros/issues/145)).

## Current guarantee (v1.0–v1.3)

In Protocols v2 and v3 of `/v1/pyloros/challenge` (see
[Remote reader](remote-reader.md) and [C ABI](c-abi.md)), the 40-bit comparison
code (`XXXX-XXXX`) is derived via RFC 8446 §7.5 from the TLS 1.3 session
exporter secret and the 32-byte client challenge.

- **What it proves today:** the comparison code identifies *which* remote host
  and *which* in-flight authentication attempt is holding the physical reader
  reservation.
- **What it does not prove today:** the code does not cryptographically bind
  *what* operation the remote host is asking the user to approve (for example,
  a `sudo` command, a package release, or a target account/PAM service). An
  operator relies on matching the host alias and comparison code out of band.

## Agreed architectural decisions (15 December 2026)

Both decisions below were approved unanimously (12–0) as the baseline for
operation-bound approvals after v1.1.0:

### P1A — Challenge binding with domain separation and trusted-view verification

- Implement operation binding as a **separate protocol extension** rather than
  mutating the existing v2/v3 authentication framing in place.
- Bind the cryptographic digest of an unambiguous description of the requested
  operation to the fresh 32-byte challenge generated inside the Pyloros library,
  using explicit domain separation so an authentication proof cannot be
  replayed as an operation-approval proof (or vice versa).
- Require a **trusted view** on the operator side to verify the binding between
  the displayed operation description and the challenge before the physical
  token is read.

### P2A — Token profile for isolated publication-approval demonstrations

- Any isolated demonstration or gate for software publication approval uses
  **`piv-p256` only** (full 32-byte challenge entropy, avoiding the 4-byte EMV
  Unpredictable Number bound documented in [`SECURITY.md`](../SECURITY.md)).
- This restriction applies to the isolated publication-approval flow only; it
  does **not** restrict interactive login or `sudo` profiles, which continue to
  support `piv-p256`, `emv-mastercard-cda`, and `emv-visa-fdda` according to
  each host and account policy.

## Open items

This record left five points open: the format of the description with its hash
construction, the protocol version and protection against a downgrade, the way
to the trusted view, the isolation of that view, and the part that Linux-PAM
takes. [Operation-bound approval (protocol 4)](operation-binding.md) proposes an
answer to each of them. It is not implemented. It needs a security review and
the confirmations listed there before a release.
