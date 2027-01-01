# Native Windows approval for remote PAM

**Design for review, [#175](https://github.com/mateusz-klatt/pyloros/issues/175).**
No release currently accepts this proof. The
[Edge experiment](../examples/webauthn-lab/README.md) exercised a browser on
loopback. A native prompt, remote approval and hardware attestation each
need separate evidence. Leave production credentials and PAM policies alone
during the trial.

| Target | What the Linux verifier must establish | What remains outside the claim |
| --- | --- | --- |
| 1.6.0, optional Windows Hello | A dedicated enrolled credential signed a fresh request with user presence and verification. | The provider, the particular gesture and hardware protection. |
| 1.7.0, optional TPM requirement | The same checks plus trusted attestation of this credential's TPM key at enrollment, with the key still authorized at use. | A general statement about device health or the Windows login identity. |

Both additions must preserve the public [C ABI](c-abi.md), existing
configuration and card flows. Reconsider a major version if an incompatible
change becomes necessary. Browser credentials remain a
[separate experiment](hello-and-passkeys.md).

## Trust and enrollment

Linux owns the account, permitted method, credential record, deadline and
decision. The proxy authenticates the requesting host over mutual TLS.
Tray owns the trusted display and the native Windows interaction in the
active, unlocked user session. The user must be able to decline before
Windows can recognize a face. The verifier cannot infer which fields the
operator saw from a WebAuthn signature alone.

1. Authorize enrollment separately for the intended account. Require an
   independent recovery method, a new credential and a fresh, single-use
   registration challenge. Give registration its own purpose label and
   require `webauthn.create`. Reserve a separate label for any future
   browser flow. Never import an existing Windows sign-in key.
2. Use a dedicated relying party (RP) and exact origin. In the native lab
   try `pyloros-native-lab.invalid` and `https://pyloros-native-lab.invalid`.
   Record refusal as an unsupported combination. Reserve production values
   for review after the measurement. Native code supplies the client data
   itself, so the origin alone cannot authenticate the application.
3. Run [registration verification](https://www.w3.org/TR/webauthn-3/#sctn-registering-a-new-credential)
   on Linux. Start with ES256, user presence (UP) and user verification
   (UV) required. For this trial reject backup eligibility (BE) or backup
   state (BS) at registration and use. These flags cannot establish TPM
   protection. Require the additional evidence below for the TPM policy.
4. Bind the credential ID and public key to the RP, origin, native channel,
   account, opaque user handle, algorithm and approved policy. Reject reuse
   across accounts. Store a revocable enrollment generation and the evidence
   needed to re-evaluate trust. Keep native records and mutable counters
   outside the [card binding files](../src/bindings.cpp). Older readers
   reject an entire file containing an unknown profile.

## One approval

1. Linux selects one allowed policy and an enrolled credential for the
   account before connecting. For the first trial send one allowed ID.
   The proxy learns this identifier. Keep it out of logs. Test discovery
   separately, requiring a matching user handle if there is no allow list.
2. Reuse the canonical PAM description `D`, nonce `N` and bound challenge
   `C` from [operation binding](operation-binding.md#hash-construction).
   Both endpoints derive the code and the WebAuthn challenge below from
   their own inputs on this connection. The proxy checks the client alias
   and requested policy before prompting.
3. Tray re-encodes the displayed fields and verifies their digest before
   display and again on **Approve**. Show the authenticated alias, service,
   account, optional requester and terminal, method, remaining time and
   comparison code. For `sudo` this covers authentication of the invoking
   account. It cannot cover a command or target user. A mismatch ends the
   attempt. The approval button must have no default focus.
4. Only after display acknowledgment and explicit approval, deliver the
   challenge to Tray and ask the
   [native authenticator](https://learn.microsoft.com/en-us/windows/win32/api/webauthn/nf-webauthn-webauthnauthenticatorgetassertion)
   for a platform credential with UV required. Use one fixed deadline
   through the dialog and reply. Cancel on rejection, timeout, lock,
   session switch or disconnect. Drop late completions, including a result
   returned after cancellation. A lost connection requires a new attempt
   even if the gesture completes successfully.
5. Linux performs [assertion verification](https://www.w3.org/TR/webauthn-3/#sctn-verifying-assertion)
   using the stored key. Check the exact ID, any returned handle, RP ID
   hash, type `webauthn.get`, origin, challenge, UP, UV, backup policy and
   permitted extensions. Reject duplicate JSON keys, cross-origin data and
   any top origin. Verify against the original client data bytes. Apply
   the [counter and state checks](hello-and-passkeys.md#linux-verification-checklist).
6. Atomically recheck expiry, enrollment generation, revocation and counter,
   persist the new state and consume the attempt once. Fail if that update
   cannot complete. Revocation cancels pending requests. Replacing a device
   requires a new authorized enrollment on each verifier.

### Candidate challenge and test vectors

This proposal is for cross-implementation tests. Transport framing and
registration use separate reviews. Never use an assertion as registration
evidence. Keep the existing comparison code derivation for `C`.

* `P` is one byte, `01` for the native UV policy or `02` for the additional
  TPM requirement. Reject unknown values. Linux determines the expected
  value from local policy. The selector conveys no evidence about the key.
* Linux and the proxy each derive `E` using the regular
  [TLS exporter](https://www.rfc-editor.org/rfc/rfc8446#section-7.5)
  after the handshake on the connection that carries the request and
  reply. Use the label `EXPORTER-pyloros-native-webauthn-v1` with the
  32 raw bytes of `C` as context and request 32 bytes of output. Exporter
  failure ends the attempt. Keep the five-byte display value separate.
* Concatenate raw bytes in the following order. The label is ASCII,
  followed by exactly one zero byte. Hash all 96 bytes. Encode `W` as
  unpadded base64url in the client data.

```text
W = SHA-256("Pyloros native WebAuthn get v1" || 0x00 || P || C || E)
```

Use the [first operation vector](operation-binding.md#test-vectors)
(`sudo`, `alice`, `alice`, `/dev/pts/3`). Substitute the 32 consecutive
bytes `20` through `3f` (hex) for `E` in this unit test only.

| P (hex) | Expected challenge in client data |
| --- | --- |
| `01` | `Egj77CGEEqpbrglmmnvPCRp0GIMaCC6Tk_aE5NHfOeM` |
| `02` | `0ymjPxQ6ri9Womfbo4H9G-ixgrQTfH7LCf2uZlr4wKY` |

Test real exporter agreement over loopback mutual TLS separately. A new
connection, changed description, nonce or policy must invalidate the old
assertion. Never transfer the exporter output to Tray. Authenticate both
processes and bind the local exchange of `W` and the proof to one pending
request in the same Windows session. Match the request, displayed digest
and policy before calling Windows. Reject messages from a replaced process
or a previous session. Never use the displayed code as a request ID.

## Additional gate for the TPM policy

Obtain operator consent for identifying attestation data before requesting
it. Follow the [WebAuthn TPM procedure](https://www.w3.org/TR/webauthn-3/#sctn-tpm-attestation)
at registration. Verify the attestation signature, trust path and
certificate policy, the binding to the registration challenge and the
match between the attested public area and the enrolled credential key.
Require reviewed key attributes, algorithms, trust anchors and revocation
rules that establish the required hardware protection. Document which
TPM implementations meet the policy before enabling it.

Reject missing, untrusted or mismatched evidence. A successful Hello prompt,
a TPM inventory result or an attestation for a different key is insufficient.
Existing enrollments cannot acquire this policy automatically. At each use,
require a fresh UV assertion from the same authorized key. If the necessary
evidence is unavailable, keep this policy disabled.

## Compatibility and acceptance

| Request | Expected result |
| --- | --- |
| Existing PIV or EMV with old and new peers | Preserve the current protocol, profile mask and display checks. Exercise both upgrade orders. |
| Rollback to 1.5.x with native credentials on disk | Restore the previous configuration and confirm existing cards still work. |
| C ABI, Java, .NET or CLI verification by default | Keep protocol 3. No Hello response can satisfy a card request. |
| Local PAM or `supervisor=` with only a native enrollment | Treat the account as having no local card binding. |
| Hello with a card-only client, proxy or display | Refuse before invoking a credential. Never retry as a card or with an older protocol. |
| Both a card and Hello enrolled | Request only the selected method. Denial ends the attempt. |
| Hello with all capable peers | Complete a round trip without a PC/SC reader. Verify denial and cancellation before and during the prompt. |
| TPM required with a UV-only registration | Refuse even if Hello succeeds. Test a valid attested key and its revocation on physical hardware. |

Vary one input at a time in the verifier tests. Reject a different RP,
account, credential, policy or user handle, missing UP or UV, forbidden
backup flags, expired attempts, revoked keys, replay and malformed lengths.
Exercise zero counters, increasing counters, regression and parallel replies.

Use a distinct versioned proof and authenticated local exchange. Keep
assertions and challenges off the existing JSONL display channel. Measure
against the [transport budgets](hello-and-passkeys.md#transport-and-time-limits)
before freezing formats. Bound enrollment and attestation separately.
Keep card protocols 2–4, JSONL 3, C ABI 1.0, the SDKs and CLI defaults
unchanged. The [shared proxy policy](https://github.com/mateusz-klatt/pyloros/issues/171#issuecomment-8277628447)
and later CLI or SDK extensions must never create an exception to operation
binding for native approval.

Before any rollout, review the local exchange, native RP choice, recovery,
state storage and timeout behavior independently. Run an isolated Windows
trial and remote Linux trials with disposable accounts. Record platform
versions, sizes, timings and outcomes only. Do not retain raw responses,
identifiers, attestation certificates or comparison codes in test reports.
