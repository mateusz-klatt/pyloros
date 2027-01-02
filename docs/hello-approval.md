# Native Windows approval for remote PAM

**Design for review, [#175](https://github.com/mateusz-klatt/pyloros/issues/175).**
No release currently accepts this proof. The
[Edge experiment](../examples/webauthn-lab/README.md) exercised a browser on
loopback. A native prompt, remote approval and hardware attestation each
need separate evidence. Leave production credentials and PAM policies alone
during the trial.

| Target | What the Linux verifier must establish | What remains outside the claim |
| --- | --- | --- |
| 1.6.0, optional Windows Hello | The enrolled key signed a fresh request and reported presence and verification. | The provider, the particular gesture, the truth of those flags on an untrusted authenticator and hardware protection. |
| 1.7.0, optional TPM requirement | The same checks plus a separate TPM-resident Pyloros P-256 key certified by a TPM-bound AIK and activated against a confirmed (and optionally manufacturer-chained) EK, signing every approval alongside the Hello key (`K1–K14`). | That the Hello key itself is in the TPM, that the TPM saw a person, a general statement about device health, or the Windows login identity (`D2`). |

Both additions must preserve the public [C ABI](c-abi.md), existing
configuration and card flows. Reconsider a major version if an incompatible
change becomes necessary. Browser credentials remain a
[separate experiment](hello-and-passkeys.md).
Software publication is outside this proposal. Keep the existing
[P2A decision](pyl6-approval-binding.md) unchanged.

## Trust and enrollment

Linux owns the account, permitted method, credential record, deadline and
decision. The proxy authenticates the requesting host over mutual TLS.
Tray owns the trusted display and the native Windows interaction in the
active, unlocked user session. The user must be able to decline before
Windows can recognize a face. The verifier cannot infer which fields the
operator saw from a WebAuthn signature alone.

Enable this method explicitly on both hosts and only for the selected
PAM service and accounts. Keep it outside the default card mask. Require
a local Windows session and decline redirected or remote sessions. A key
may remain available between prompts. Trust in that Windows account,
the software running in it and its enrollment controls matters even
when no physical card is present. Neither platform attachment nor an
authenticator identifier proves the provider. Treat an unexpected
Windows prompt as a reason to cancel.

1. Authorize enrollment separately for the intended account. Require an
   independent recovery method, a new credential and a fresh, single-use
   registration challenge. Give registration its own purpose label and
   require `webauthn.create`. Reserve a separate label for any future
   browser flow. Never import an existing Windows sign-in key.
   A privileged Linux enrollment tool starts the operation over mutual
   TLS. Bind the response to that connection and account. Display the
   registration purpose, authenticated host alias, account and comparison
   code in Tray and require explicit confirmation.
2. Use a dedicated relying party (RP) and exact origin. In the native lab
   try `pyloros-native-lab.invalid` and `https://pyloros-native-lab.invalid`.
   Record refusal as an unsupported combination. Reserve production values
   for review after the measurement. Native code supplies the client data
   itself, so the origin alone cannot authenticate the application.
3. Run [registration verification](https://www.w3.org/TR/webauthn-3/#sctn-registering-a-new-credential)
   on Linux. Start with ES256, user presence (UP) and user verification
   (UV) required. For this trial reject backup eligibility (BE) or backup
   state (BS) at registration and use. These flags cannot establish TPM
   protection. Request no identifying attestation in the 1.6.0 flow.
   The TPM policy requires a new enrollment with the evidence below.
4. Before saving, require a test assertion with the new key on the same
   authenticated connection. Use a fresh challenge bound to the enrollment
   operation. The test establishes possession and cannot authorize login.
   Save nothing on cancellation, failure or expiry.
5. Bind the credential ID and public key to the RP, origin, native channel,
   account, authenticated reader identity, opaque user handle, algorithm
   and approved policy. Start with one active key per account and reader.
   Reject reuse across accounts. Store a revocable enrollment generation
   and protect any evidence needed to re-evaluate trust. Keep native records
   outside the [card binding files](../src/bindings.cpp). Older readers
   reject an entire file containing an unknown profile.
6. The reader identity has two parts: `server_dns_name` from `remote.conf` in
   lower case ASCII, and the SHA-256 of the DER SubjectPublicKeyInfo of the
   proxy certificate. Linux selects the record by account and name. After the
   normal certificate and name checks, and before it sends the credential ID
   or the challenge, it compares the public key. Another key ends the attempt
   without a prompt and without a card. 1.6.0 never updates the stored key by
   itself: `root` revokes the registration and registers again.

## One approval

1. Linux selects the method and an enrolled credential for the account
   and reader before connecting. A card-only account keeps its card flow.
   An account that requires Hello or TPM must fail if the required record
   is missing. Tray may approve or decline the selected method only.
   For the first trial send one allowed ID.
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
   even if the gesture completes successfully. Measure whether Windows
   closes the prompt separately from whether the verifier rejects its
   result. Compare the default five-second client timeout with a separate
   test using client `timeout_ms=40000`, proxy `handshake_timeout_ms=5000`
   and proxy `request_timeout_ms=30000`. The client needs time for the
   handshake and the final reply as well as the prompt.
5. Linux performs [assertion verification](https://www.w3.org/TR/webauthn-3/#sctn-verifying-assertion)
   using the stored key. Check the exact ID, any returned handle and the RP
   ID hash. Restrict this trial to 37 bytes of authenticator data with flags
   exactly `0x05` (UP and UV) and a valid ES256 signature in strict DER
   form, with `r` and `s` from 1 to one less than the group order. A high
   `s` is valid. Use the same fixed UTF-8 [client data](https://learn.microsoft.com/en-us/windows/win32/api/webauthn/ns-webauthn-webauthn_client_data)
   on Windows and Linux, including `webauthn.get`, the pinned origin and
   the challenge. Verify interoperability with the fixture below before
   integration. Keep incoming JSON, CBOR and attestation parsing outside
   PAM. Browser verification still needs the original client bytes.
6. Re-read the authorized record. Check its generation and the attempt
   deadline, then reject a revoked or replaced key. Serialize the decision against
   revocation and consume the pending attempt exactly once, including
   cancellation or refusal. PAM keeps attempt state in memory and writes
   no persistent signature counter in 1.6.0. A new nonce and the TLS
   binding provide freshness. This design cannot flag a possible credential
   copy from a counter regression. Replacing a device requires a new
   authorized enrollment on each verifier.

### Candidate challenge and test vectors

This proposal is for cross-implementation tests. Transport framing and
registration use separate reviews. A login assertion cannot enroll a
credential. A test assertion proves possession of a newly registered key
and cannot replace TPM attestation. Keep the existing comparison code
derivation for `C`.

* `P` is one byte, `01` for a native assertion. Reject every other value,
  including `02`. A TPM requirement is a local Linux check against trusted
  enrollment evidence for the selected key. It uses the same assertion.
* Linux and the proxy each derive `E` using the regular
  [TLS exporter](https://www.rfc-editor.org/rfc/rfc8446#section-7.5)
  after the TLS 1.3 handshake, without early data, on the connection that
  carries the request and reply. Use the label
  `EXPORTER-pyloros-native-webauthn-v1` with the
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

The native lab fixture uses exactly these 147 UTF-8 bytes, without a BOM
or terminating newline. Its SHA-256 digest is
`efa85f81907461286d53d1c7399957d2bb5706b7a5857335977e958a7c7a87c0`.

```json
{"type":"webauthn.get","challenge":"Egj77CGEEqpbrglmmnvPCRp0GIMaCC6Tk_aE5NHfOeM","origin":"https://pyloros-native-lab.invalid","crossOrigin":false}
```

For the negative fixture, substituting `02` for `01` gives
`0ymjPxQ6ri9Womfbo4H9G-ixgrQTfH7LCf2uZlr4wKY`. Reject this challenge.

Test real exporter agreement over loopback mutual TLS separately. A new
connection, changed description, nonce or profile must invalidate the old
assertion. Never transfer the exporter output to Tray. Authenticate both
processes and bind the local exchange of `W` and the proof to one pending
request in the same Windows session. Match the request, displayed digest
and policy before calling Windows. Reject messages from a replaced process
or a previous session. Never use the displayed code as a request ID.

### Enrollment fixtures

For the isolated native trial, encode enrollment as version `01`, operation
kind `02`, then just the account field with its existing tag, length and
validation rules. For `alice` the bytes of `D` are `01020205616c696365`.
The operation kind and field tag occupy different positions. This kind
is specific to the proposed native exchange. Protocol 4 continues to
accept only its existing PAM kind.

Derive the registration challenge from this `D` using the construction
above with the label `Pyloros native WebAuthn create v1` and client data
type `webauthn.create`. Use the same enrollment description and connection
for the possession test with a fresh nonce and the `get` construction.
Recompute `C` and the exporter context for each step. Test that neither
result can satisfy a login or enroll a key for another account.

The profile of 1.6.0 accepts only this form of authenticator data at registration:

* The flags are exactly `0x45` (UP, UV and attested credential data).
  Refuse extension data and bytes after the public key.
* The credential ID has 1 to 1023 bytes. The separate user handle has
  1 to 64 bytes.
* The public key is a point on P-256 in the canonical COSE form of
  77 bytes, `{1: 2, 3: -7, -1: 1, -2: x, -3: y}`.
* Any counter and any AAGUID are allowed. They prove nothing. A later policy
  with attestation has its own rules for the AAGUID.

The [test vectors](../tests/hello_vectors.hpp) cover a login, a registration
and the possession test.

## Native trial on Windows 11

One isolated local trial used Windows 11, WebAuthn API version 9, the
lab RP above and a PIN. Registration took 10.5 seconds and two successful
ES256 assertions took 5.8 and 5.3 seconds. The authenticator reported
counters of 0, 1 and 2. The assertions had 37 bytes of authenticator data
and flags `0x05`. The client verified the signatures against the original
client data. Cancellation closed the prompt. The system prompt could
outlive the requested timeout, so Tray must enforce its own deadline,
remember the reason for cancellation and discard any late result.

The test credential was removed. Face recognition, remote PAM and the
live exporter exchange remain untested. The TPM attestation used RS1
(SHA-1), which fails the proposed algorithm policy. The successful ES256
assertions do not change that result. The encoded registration evidence
also exceeded the 4,096-byte display command budget.

## Additional gate for the TPM policy

Obtain operator consent for identifying attestation data before requesting
it. Follow the [WebAuthn TPM procedure](https://www.w3.org/TR/webauthn-3/#sctn-tpm-attestation)
at registration. Verify the attestation signature, trust path and
certificate policy, the binding to the registration challenge and the
match between the attested public area and the enrolled credential key.
The enrollment verifier takes the original registration authenticator
data, TPM 2.0 evidence (algorithm, signature, chain, `certInfo` and
`pubArea`), locally computed client data hash, credential public key and
local trust policy. Bound the number and size of inputs before parsing.
Return a verification result or a specific refusal. In addition to the
WebAuthn checks, require `fixedTPM`, `fixedParent`, `sensitiveDataOrigin`
and signing capability. Exclude restricted and decryption keys. Pin approved
trust anchors and define validity, revocation and algorithm rules before
accepting evidence. Refuse unapproved algorithms even if Windows reports
success. Document which TPM implementations meet the policy before
enabling it. Restrict access to identifying evidence to the verifier.

Reject missing, untrusted or mismatched evidence. A successful Hello prompt,
a TPM inventory result or an attestation for a different key is insufficient.
Existing enrollments cannot acquire this policy automatically. At each use,
require a fresh UV assertion from the same authorized key. If the necessary
evidence is unavailable, keep this policy disabled.

## A separate key in the TPM (1.7.0)

In the Windows 11 lab trial above, Windows attested the Hello key with SHA-1
(`RS1`), which fails the algorithm gate. To enforce a SHA-256 hardware-key
policy on unmodified Windows 11 hardware without relying on WebAuthn TPM
attestation of the Hello key, **1.7.0 uses a separate TPM-resident Pyloros
P-256 key** (`#175`, validated in the Windows 11 hardware trial
`#175#issuecomment-8306343406`, `TRIAL: PASS`).

Three keys of the TPM participate, and Linux checks each independently:

- the **endorsement key** (EK, RSA 2048–4096, `e = 65537`), which identifies the
  TPM itself;
- the **attestation key** (AIK, ephemeral unnamed RSA-2048 SHA-256 RSASSA key
  on Windows), which certifies the Pyloros key;
- the **Pyloros key** (non-exportable P-256 key in
  `MS_PLATFORM_KEY_STORAGE_PROVIDER`), which signs approvals alongside the
  Windows Hello key.

Windows creates the Pyloros key and the AIK unprivileged. Only
`TPM2_ActivateCredential` runs inside a minimal elevated helper (UAC prompt at
enrollment only) using the 770-byte `BCRYPT_OPAQUE_KEY_BLOB` exported from
the unprivileged process. The Tray itself stays unprivileged.

### Trust rules (`K1`–`K14`)

- **EK confirmation (`K1`, `K2`):** Linux stores confirmed EK SPKI SHA-256
  digests in `/etc/security/pyloros-hello/.eks` (`PYLOROSEK1\n`, `0600`,
  `root:root`, updated atomically under the store `flock` via
  `pylorosctl hello trust-ek`, `untrust-ek`, and `list-eks`, separate from card
  bindings `E6`). Enrollment refuses before generating or sending any secret if
  the reader host's EK fingerprint is not confirmed in `.eks`, printing the
  SHA-256 fingerprint so `root` can compare it out-of-band with the value shown
  by Windows on the reader host.
- **Optional manufacturer certificate chain (`K3`, `K4`):** when
  `tpm_ek_ca_cert = <absolute_pem_path>` is configured, enrollment also
  requires a v3 non-CA leaf certificate with `keyEncipherment` (and EK EKU
  `2.23.133.8.1` when present) matching `endorsement_spki_der`, chaining to the
  explicitly configured roots inside an empty `X509_STORE` (system roots are
  ignored). A missing, mismatched, or foreign-root chain is refused even if the
  EK fingerprint is confirmed.
- **AIK validation before secret generation (`K5`–`K7`):** Linux validates the
  raw `TPMT_PUBLIC` `attestation_area` before generating any activation secret:
  `restricted`, `fixedTPM`, `fixedParent`, `sensitiveDataOrigin`, and `sign`
  must be set; `decrypt` must be clear; scheme must be `RSASSA` with `SHA-256`;
  and `nameAlg` must be `SHA-256`. There is no wire field for an AIK name:
  Linux always computes the 34-byte TPM Name `0x000b || SHA-256(attestation_area)`
  itself.
- **Pure-OpenSSL `TPM2_MakeCredential` & single-connection activation (`K8`):**
  Linux builds standard `TPM2B_ID_OBJECT || TPM2B_ENCRYPTED_SECRET` directly
  with OpenSSL (`KDFa` SHA-256 `"STORAGE\0"` → `AES-128-CFB` with zero IV,
  `KDFa` SHA-256 `"INTEGRITY\0"` → `HMAC-SHA256`, `RSAES-OAEP-SHA256` with label
  `"IDENTITY\0"`), without the 8-byte `tpm2-tools` header so Windows
  `NCRYPT_PCP_TPM12_IDACTIVATION_PROPERTY` accepts the raw bytes directly.
  Wrong, late, reused, or cross-connection secrets are refused, and ephemeral
  secret buffers are cleansed with `OPENSSL_cleanse`.
- **Certified Pyloros key (`K9`, `K10`):** `certInfo` must start with
  `TPM_GENERATED`, have type `certify`, carry a valid AIK signature over the
  enrollment certify challenge below, and describe a P-256 key (`nameAlg = SHA-256`,
  `fixedTPM`, `fixedParent`, `sensitiveDataOrigin`, `sign`, no `restricted`,
  no `decrypt`) distinct from both the AIK and the Windows Hello key.
- **Paired dual-signature verification (`K11`–`K13`):** every login approval
  under `hello-tpm-v1` verifies **both** the Windows Hello ES256 assertion (`W`)
  and the Pyloros TPM P-256 strict-DER ES256 signature (`r, s ∈ [1, n-1]`) over
  `T_get` below, for the same attempt, TLS 1.3 connection exporter `E`, bound
  challenge `C`, and paired `(hello_pubkey, tpm_pubkey)` record. Missing, wrong,
  or cross-purpose signatures are refused. A `hello-tpm-v1` record always
  requires both signatures even when `windows_hello_tpm = off` (`K12`).
- **Downgrade & older-proxy refusal (`K14`):** all `tpm-v1` ceremonies use
  **`X-Pyloros-Protocol: 6`** (`hello-v1` stays on Protocol 5). Proxies on
  `1.4.x`, `1.5.x`, `1.6.0`, or Hello-only `1.7.0` reject Protocol 6 with HTTP
  `426 Upgrade Required` before reserving the reader or showing a Windows Hello
  prompt. Under `windows_hello_tpm = required`, existing `1.6.0` `hello-v1`
  records are refused with no card fallback (`T5`, `T6`).

### TPM domain challenges, storage, and framing

With `profile = 0x01`, bound challenge `C` (32 bytes), and TLS 1.3 exporter `E`
(32 bytes, same exporter label and connection as `W`), Linux and the reader host
derive separate 32-byte SHA-256 challenges for each TPM operation:

```text
T_get     = SHA-256("Pyloros native TPM approve v1"        || 0x00 || 0x01 || C  || E)
T_cert    = SHA-256("Pyloros native TPM certify v1"        || 0x00 || 0x01 || C1 || E1)
T_confirm = SHA-256("Pyloros native TPM enroll confirm v1" || 0x00 || 0x01 || C2 || E2)
```

Each label is ASCII followed by exactly one zero byte (30, 30, and 37 bytes
including the `0x00`).

- **Enrollment record (`PYLOROSHELLO1\n`):** `hello-v1` keeps its 9
  tab-separated fields unchanged; `hello-tpm-v1` stores 11 tab-separated fields
  (those 9 fields followed by hex-encoded `tpm_p256_pubkey` and
  `ek_spki_sha256`).
- **Configuration (`remote.conf`):** `windows_hello_tpm = off | required`
  (default `off`; rejected if `windows_hello = off`) and optional
  `tpm_ek_ca_cert = <absolute_pem_path>`.
- **3-step single-connection enrollment (Protocol 6):**
  1. `enroll` → `102` → `200` with `wire_proof_kind_tpm_attestation` (`0x04`):
     registration authenticator data, EK SPKI DER, 0–4 EK certificates, AIK
     `TPMT_PUBLIC`, and `NCryptCreateClaim` evidence over `T_cert`.
  2. Linux verifies `K1`–`K7`, `K9`, and `K10`, then sends `activate` with
     `activation_blob` and fresh nonce `N2` on the same TLS 1.3 connection.
  3. `200` with `wire_proof_kind_tpm_confirmed` (`0x05`): 32-byte recovered
     secret, Hello possession assertion, and TPM signature over `T_confirm`
     (`K8`). Nothing is saved if any step fails, times out, or is cancelled.
- **1-RTT login (Protocol 6):** `auth` → `102` → `200` with
  `wire_proof_kind_tpm_assertion` (`0x03`): Hello assertion proof and TPM
  approval signature over `T_get` (`K11`–`K13`).
- **Local Tray–proxy pipe (`0x07`–`0x0c`):** extends the existing pipe with
  `tpm_get_assertion` (`0x07`), `tpm_assertion_result` (`0x08`),
  `tpm_make_credential` (`0x09`), `tpm_credential_result` (`0x0a`),
  `tpm_activate_confirm` (`0x0b`), and `tpm_activate_result` (`0x0c`), with
  `max_pipe_frame_size = 32768` and direction enforcement via
  `is_tray_to_proxy_payload`. Bounds enforced before parsing: EK SPKI `<= 2048`,
  EK certificates `<= 4` (`<= 4096` each), `TPMT_PUBLIC` `<= 1024`, `certInfo`
  `<= 1024`, RSA signature `<= 512`, and `activation_blob` `<= 2048` bytes.
- **Wording boundary (`D2`):** with a separate TPM key, 1.7.0 may state that
  the approval came from the registered computer. It must **never** state that
  the Windows Hello key itself resides in the TPM or that the TPM verified the
  person. Out-of-band EK fingerprint confirmation (`K1`) prevents replacement in
  transit, but a Windows host already compromised during registration can
  present a software TPM EK; only a verified manufacturer chain (`K3`) detects
  that. Without `K3`, documentation must describe the trust anchor as "the TPM
  that Windows showed at the registration".

## Compatibility and acceptance

[Acceptance tests](hello-acceptance.md) lists the cases that a release has to
pass, including old and new versions together.

Use a distinct versioned proof and authenticated local exchange. Keep
assertions and challenges off the existing JSONL display channel. Measure
against the [transport budgets](hello-and-passkeys.md#transport-and-time-limits)
before freezing formats. Bound enrollment and attestation separately.
Keep card protocols 2–4, JSONL 3, C ABI 1.0, the SDKs and CLI defaults
unchanged. `hello-v1` uses Protocol 5 and `tpm-v1` uses Protocol 6. The
[shared proxy policy](https://github.com/mateusz-klatt/pyloros/issues/171#issuecomment-8277628447)
and later CLI or SDK extensions must never create an exception to operation
binding for native approval.

Before any rollout, review the local exchange, native RP choice, recovery,
state storage and timeout behavior independently. Run an isolated Windows
trial and remote Linux trials with disposable accounts. Record platform
versions, sizes, timings and outcomes only. Do not retain raw responses,
identifiers, attestation certificates or comparison codes in test reports.
