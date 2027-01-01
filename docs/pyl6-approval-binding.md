# Operation-bound approval design decisions (PYL-6)

**Implemented for remote PAM in 1.5.0.** The proxy, Windows Tray and remote
PAM client support [protocol 4](operation-binding.md). See the
[reader-first upgrade instructions](operation-binding.md#peers-of-different-versions).
This record preserves the decisions from 15 December 2026
([#145](https://github.com/mateusz-klatt/pyloros/issues/145)).

## What protocols 2 and 3 establish

In Protocols v2 and v3 of `/v1/pyloros/challenge` (see
[Remote reader](remote-reader.md) and [C ABI](c-abi.md)), the 40-bit comparison
code (`XXXX-XXXX`) is derived via RFC 8446 §7.5 from the TLS 1.3 session
exporter secret and the 32-byte client challenge.

For these protocols the operator compares the host alias and code to
identify the attempt that holds the reader reservation. The challenge
contains no description of the operation being approved.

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

[Protocol 4](operation-binding.md) addresses the five original design
questions for remote PAM. It binds the PAM service and account, plus the
requester and terminal when available. For `sudo`, the command and target
account remain outside that description.

[Step 6 of #171](https://github.com/mateusz-klatt/pyloros/issues/171)
tracks the option to require an operation, support in
`pylorosctl remote verify`, the C ABI and the SDKs, and a separate
operation for publication approval. In 1.5.0 the CLI verification command
and both SDKs still use [protocol 3](c-abi.md#protocol-3-and-migration).
