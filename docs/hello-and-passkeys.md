# Windows Hello and passkeys for remote authentication

**Research for [#175](https://github.com/mateusz-klatt/pyloros/issues/175)
and [#176](https://github.com/mateusz-klatt/pyloros/issues/176).** Pyloros
1.5.0 supports [PIV and two EMV profiles](../include/pyloros/token.hpp).
The proxy, Tray and remote PAM now use [operation binding](operation-binding.md)
for cards. The released client has no Hello or passkey enrollment or verification.
These proposals leave protocol 4 for cards and make no change to deployed
authentication.

See the [native Windows approval proposal](hello-approval.md) for the
separate Hello and TPM acceptance criteria and the interoperability vectors.

**Local experiment.** In one [Windows 11 trial](../examples/webauthn-lab/README.md#reproduce-the-checks),
the operator created a test passkey in Edge and approved a request.
Linux in WSL verified the assertion over HTTP on loopback. The lab grants
no access and runs independently of PAM, Tray and the reader proxy.

**Next experiment.** Use a disposable Linux verifier, a dedicated HTTPS
site on the test network and a new passkey in Edge or Chrome with Windows
Hello. With the card reader unplugged, Linux should verify a single
approval using its own copy of the enrolled public key. Repeat without
internet access to check that local approval can work independently of
an external service.
Then compare the native Windows dialog in a separate trial. Tray is the
natural place to show a request on Windows if it can keep that display
and the system prompt in the same trusted session.

## What the verifier can learn

Choose the client and the key policy independently. A browser can use a
local authenticator. A Windows prompt can offer more than one provider.

| Client or key | Evidence available to Linux | Question for the trial |
| --- | --- | --- |
| Browser WebAuthn | A browser enforces the site's relationship to the relying party (RP) ID. Check the exact HTTPS origin and RP ID hash. | Can a trusted page show only the active request and return the entire assertion to its verifier? |
| Native [Win32 WebAuthn](https://learn.microsoft.com/en-us/windows/win32/api/webauthn/nf-webauthn-webauthnauthenticatorgetassertion) | The caller supplies the RP ID and [client data](https://learn.microsoft.com/en-us/windows/win32/api/webauthn/ns-webauthn-webauthn_client_data). The origin string alone cannot identify the calling app. | How will the proxy authenticate the program and session? Keep enrollment, RP IDs and acceptance rules separate from the web trial. |
| Dedicated TPM key through CNG | [Key attestation](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/component-updates/tpm-key-attestation) can establish properties of a particular key. A signature alone says nothing about a fresh user check. | Verify the attestation chain, key binding and export policy. What evidence of verification on each use can Linux check? |
| [Windows certificate store](https://github.com/mateusz-klatt/pyloros/issues/174) | The provider, allowed key use and policy vary by certificate. | Keep this comparison separate. Never reuse Windows sign-in, S/MIME, release signing or mutual TLS keys. |

Use the [signed authenticator flags](https://www.w3.org/TR/webauthn-3/#sctn-authenticator-data)
to enforce the policy recorded at enrollment.

| Backup eligible (BE) | Backed up (BS) | Proposed policy |
| --- | --- | --- |
| 0 | 0 | Single device. A TPM requirement still needs trusted evidence for this credential. |
| 1 | 0 or 1 | Explicit opt-in to a multi-device credential, even before the first backup. Include provider recovery in the trust decision. |
| 0 | 1 | Reject the inconsistent pair. |

Reject changes to BE. BS can change for an eligible credential. A Hello
prompt, a model identifier (AAGUID), user verification or an available TPM
cannot establish that a specific key is hardware protected. If required
attestation is missing or untrusted, refuse that profile.

## What the person approves

Keep the [reader host trust model](../SECURITY.md). A compromised display
can misrepresent a request even when its signature verifies. The web
trial also depends on the browser, page code, extensions and the connection
between the page and the proxy.

1. Linux chooses the account, permitted credentials, profile and deadline.
   It creates a fresh nonce `N` and the canonical description `D` of this
   authentication. Keep the two peers authenticated with mutual TLS.
2. As in [PYL-6](operation-binding.md), each peer derives `C` from `N` and
   the digest of `D`. The comparison code also depends on the TLS session.
   Before showing anything, the view must reconstruct `D` from the fields
   it will show and check the digest. On mismatch, reject without a prompt.
   Show the requesting host from the proxy's local client allowlist, the
   PAM service, account, available requester and terminal, time left and
   code. For `sudo` the approval covers authentication of the account.
   It does not bind the command or the target account.
3. Check the requesting host and account against the intended login.
   The [terminal prompt](../src/pam.cpp) names the reader. Compare the
   **code** across the two displays. Require an explicit **Approve**
   action before invoking Hello. Keep the button out of default focus.
   [Showing a dialog](https://github.com/mateusz-klatt/pyloros-dotnet/blob/v1.4.0/tools/Pyloros.Tray/TrayApplicationContext.cs#L330-L342)
   and recognizing a face do not establish [intent](https://pages.nist.gov/800-63-4/sp800-63b.html#intent).
4. WebAuthn exposes its challenge in `clientDataJSON`. Give the trusted
   WebAuthn client a separate challenge `W` derived from `C` with a
   purpose-specific label. Keep `N`, `C` and signatures off the existing
   display channel. Linux derives the expected `W` independently. Agree on
   the exact encoding, profile binding and test vectors before integration.
5. Associate the result with exactly one authenticated request. Never use
   the comparison code as a session identifier or put request data in
   URLs, logs or browser history. The link between the page and that
   request still needs a design and an independent review.

## Linux verification checklist

- **Enrollment.** Authorize enrollment independently. Follow
  [WebAuthn registration](https://www.w3.org/TR/webauthn-3/#sctn-registering-a-new-credential)
  with a fresh challenge, `webauthn.create`, the expected origin and RP,
  an allowed algorithm and the applicable attestation checks. Require
  user presence (UP) and user verification (UV) at registration and use.
  Reject a credential ID already bound to another account for this RP.
- **Account.** Store the credential ID and public key, algorithm, opaque
  user handle, RP, origin, channel, key policy, evidence, flags and initial
  counter. A PEM key alone is insufficient. Resolve `rawId` against the
  intended account. If the request specified one ID, require that exact
  ID. Check any returned `userHandle` and require it for discovery without
  an allow list. Neither identifier grants access.
- **Assertion.** Follow [WebAuthn verification](https://www.w3.org/TR/webauthn-3/#sctn-verifying-assertion).
  Check `webauthn.get`, base64url of the expected `W`, the exact allowed
  origin, `rpIdHash`, UP, UV, backup policy and allowed extensions.
  Verify the signature over `authenticatorData`
  followed by SHA-256 of the original `clientDataJSON` bytes. Re-encoding
  the JSON changes what is checked.
- **Browser context.** Use one top-level HTTPS page and forbid framing.
  At both registration and authentication, Linux must reject
  `crossOrigin: true` and the presence of `topOrigin` in this trial. Check the original
  [client data](https://www.w3.org/TR/webauthn-3/#dictdef-collectedclientdata)
  for duplicate keys and reject them. Allow extra, unfamiliar top-level
  fields without using them to make the decision.
- **State.** Recheck revocation and expiry before consuming the attempt
  atomically. Some authenticators always return a zero counter. If either
  counter is nonzero and the new one has not increased, stop the trial
  and investigate. Concurrent results can arrive out of order. Design a
  separate store for mutable RP state (counter and BS) so PAM can keep
  read-only access to the [binding store](../src/bindings.cpp).
- **Recovery.** Enroll an independent spare method in advance. Revoke a
  lost credential at every verifier, cancel pending attempts and require
  separate authorization to enroll its replacement. Deleting a local copy
  may leave synchronized copies usable.

For a reference test, [Yubico Fido2Server](https://developers.yubico.com/python-fido2/API_Documentation/_modules/fido2/server.html)
accepts a supplied challenge. Set UV and origin policy explicitly.
[libfido2](https://developers.yubico.com/libfido2/Manuals/fido_assert_verify.html)
can check an assertion signature and selected fields in native code.
Pyloros still needs to enforce the full RP, account and request checks.
The production library choice remains open.

## Transport and time limits

The [card response](../src/remote_reader.cpp) carries a signature and, for
Visa, additional card data. Increasing the signature limit would still
leave out the WebAuthn fields. Use a separately versioned format and
explicit enrollment. Preserve the existing card mask, ABI and SDK defaults.
Never retry with an older protocol or a weaker profile.

The [HTTP limit](../include/pyloros/remote_reader.hpp) is 4,096 bytes
including headers. The following ES256 example is an estimate. It assumes
no extra fields and imposes trial limits of 1,024 bytes each on authenticator
data and client JSON. The [local lab](../examples/webauthn-lab/README.md#reproduce-the-checks)
records the field sizes from one assertion. The proposed wire format
remains untested.

| Component | Bytes |
| --- | ---: |
| Version, flags and five two-byte lengths | 12 |
| Credential ID and user handle at maximum length | 1,023 + 64 |
| Authenticator data and original client JSON at trial limits | 1,024 + 1,024 |
| DER signature at most | 72 |
| Binary body | 3,219 |
| Example HTTP 200 headers as in v3, one version digit and `webauthn-es256` | 186 |
| Total | 3,405 |

Base64url of that body alone takes 4,292 characters. It exceeds the
[4,096-byte proxy command limit](../src/proxy_cli.cpp) even before JSON.
Keep display events separate and investigate an authenticated channel
bound to the active session for the assertion. Budget registration and
attestation separately. Reject oversized messages without truncation.

For requests, 16 maximum-length IDs already take 16,368 bytes. Start
with a discoverable credential and no list. Compare a single allowed ID
for a non-discoverable credential, including what the reader learns.
The current proxy also selects a PC/SC reader at startup. A trial without
a reader must isolate that dependency.

In the [default configuration](../include/pyloros/remote_config.hpp) the
client has 5 seconds for the attempt. The proxy has 5 seconds for the
handshake and 15 seconds for the request after that. At reservation the
[client](../src/remote_client.cpp) reports the smaller remaining budget.
Measure how much of it is left for a person and for the reply. Showing a
prompt does not restart the clock. Compare the defaults with a longer
test deadline and measure how long each attempt holds the reservation.

## Isolated test plan and review

A Windows 11 capability check reported an
[available platform authenticator](https://learn.microsoft.com/en-us/windows/win32/api/webauthn/nf-webauthn-webauthnisuserverifyingplatformauthenticatoravailable)
and TPM 2.0 ready for attestation. The local Edge trial requested no
attestation, so it did not establish TPM protection for that credential.
The following checks remain for the remote experiment.

Use dedicated test accounts and a separate RP, with no live PAM stack,
reader proxy, signing keys or existing enrollments.

| Trial | What to check |
| --- | --- |
| [Windows Hello](https://learn.microsoft.com/en-us/windows/security/identity-protection/passkeys/) in Edge and Chrome | Try PIN and available biometrics. No prompt before an explicit choice. Verify a fresh result once on Linux. |
| Native Tray and Win32 | Check the parent window, active local session and cancellation. Refuse locked desktops, Session 0, user switches and RDP in the first trial. Test [redirection](https://learn.microsoft.com/en-us/azure/virtual-desktop/redirection-configure-webauthn) both ways. |
| TPM policy | Compare verified, missing and untrusted attestation. Record which properties Linux can actually validate. |
| [Google Password Manager](https://developers.google.com/identity/passkeys/supported-environments) and [Apple iCloud Keychain](https://support.apple.com/en-us/102195) | Check eligible credentials before and after sync and on a second device. Require explicit permission even with BS clear. |
| Phone via QR and Bluetooth | Measure time and cancellation with and without connectivity. Distinguish using a phone from copying a credential. |
| External FIDO2 key | Compare discovery and one allowed ID. Reject a touch without required UV. |
| User intent | Vary the requesting host and account, then the code. Check that the person can decline and that a rejected prompt stays closed. |
| Browser context | Reject cross-origin client data, an unexpected top origin or duplicate keys. Accept otherwise valid responses with an unknown extra field. |
| Verification and recovery | Reject a different RP, origin, account, description, expired or reused attempt and revoked key. Cancel on disconnect or session loss. Reject late results, including during re-enrollment. |

Record versions, sizes, flags, timings and outcomes (supported, unsupported
or untested). Keep identifiers, biometric data, raw responses and comparison
codes out of the results. Before deciding on implementation, obtain an
independent security review of enrollment and recovery, the trusted display,
session binding, profile separation, verifier state and compatibility with
existing card clients. Leave unsupported guarantees out of the product.
