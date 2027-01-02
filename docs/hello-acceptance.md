# Acceptance tests for Windows Hello approval

**Design for review, [#175](https://github.com/mateusz-klatt/pyloros/issues/175).** These
cases decide whether [native Windows approval](hello-approval.md) is ready for a release.
That document has the rules. If the two disagree, it is right and this one needs a fix.

**How a case is tested**

- **vector:** a case in `tests/hello_vectors.hpp`, which
  [a script](../tests/hello_vectors.py) writes from the rules alone. Linux has to give the
  listed answer.
- **CI:** an automatic test without a person.
- **person:** somebody sits at a Windows computer.

"Refuse" always means: no login, no second attempt by another method, and a message that
says why.

## Old and new versions together

| # | Client | Reader host | Expected | Test |
| --- | --- | --- | --- | --- |
| V1 | 1.5.1 PAM, cards | 1.6.0 | The same result as with 1.5.1, and no Hello button. With fixed inputs the bytes and the events are the same too. | CI |
| V2 | 1.6.0, Hello not enabled | 1.5.1 | The same request bytes as from 1.5.1. Cards work. | CI |
| V3 | 1.6.0, Hello enabled | 1.5.1 | `426` before the reader is reserved. One connection, no prompt, no retry with protocol 4. | CI |
| V4 | 1.6.0, Hello enabled | 1.6.0 with the console view or `--jsonl-events` 1 to 3 | As V3. | CI |
| V5 | 1.6.0, account with a card and a Hello key | 1.6.0 | Linux chooses the method before it connects. After a refusal the request ends. | CI |
| V6 | 1.6.0, account with a Hello key only | 1.6.0 without a card reader | Hello works. A card request gets an error of its own. The proxy of 1.5.1 does not start without a reader, so this needs a change. | CI |
| V7 | C ABI, Java, .NET, `remote verify` | 1.6.0 | Protocol 3 as before, never a result from Hello. | CI |
| V8 | 1.5.1 after a rollback, with its old configuration and the Hello keys still on disk | any | Cards work as before the upgrade. | CI |
| V9 | local PAM or `supervisor=`, account with a Hello key only | none | As an account without a key. | CI |
| V10 | 1.6.0, Hello enabled | 1.6.0 with the default policy | `422` before the reader is reserved. Each side has to enable Hello. | CI |
| V11 | 1.6.0, Hello enabled, account with a card only | any | As V2. | CI |
| V12 | 1.6.0, a PAM service whose `remote=` file does not enable Hello | any | As V2. | CI |
| V13 | 1.6.0, account that requires Hello but has no Hello key, or only one for another reader host | any | Refuse, also if the account has a card. | CI |
| V14 | approval of a publication | 1.6.0 | `piv-p256` only, as before. | CI |
| V15 | 1.6.0, Hello enabled, the record of the Hello key cannot be read, is damaged or is revoked during the request | any | Refuse, also if the account has a card. Only an account without a record for this reader host uses the card. | CI |
| V16 | 1.6.0, account with a Hello key, the reader host has the same name but another key | any | Refuse before anything about Hello is sent. No prompt, no card, and the record stays as it is. `root` has to revoke it and register again. | CI |
| V17 | 1.6.0, account with a Hello key, the reader host has another address, certificate or CA, but the same name and key | 1.6.0 | The registration stays valid if the certificate passes the normal checks. An unknown CA is refused as always. | CI |
| V18 | 1.6.0, `root` has revoked the Hello key, and a new request starts | any | The account has no record any more: it uses its card, or is refused if it requires Hello. | CI |

## The proof on Linux

Each case changes one thing in a valid proof. Everything else is right, also the signature
over the changed bytes, so that only the check in question can refuse it.

| # | Change | Expected | Test |
| --- | --- | --- | --- |
| A0 | none | accept | vector |
| A1 | another RP ID, one bit of its hash | refuse | vector |
| A2 | user presence or user verification missing | refuse | vector |
| A3 | a backup flag set | refuse | vector |
| A4 | any length but 37 bytes, the flag for attested data or for extensions | refuse | vector |
| A5 | a reserved flag set | refuse | vector |
| A6 | a challenge for another profile, account, nonce or TLS connection | refuse | vector |
| A7 | client data for a registration, with another origin, cross-origin, or with one more space | refuse | vector |
| A8 | signed by another key | refuse | vector |
| | an unknown credential ID, or the one of another account | refuse | CI |
| A9 | the response has the user handle of another account, or one with 0 or more than 64 bytes | refuse | CI |
| | the response has no user handle, and Linux asked for this credential ID | Accept. Windows may report a missing handle with length 0. Tray then leaves the field out. | CI |
| | the response has no user handle, and Linux asked for no credential ID | refuse | CI |
| A10 | a signature that is not strict DER, or with `r` or `s` out of range | refuse | vector |
| A11 | high `s`, or a small `r` or `s`, which makes its DER integer shorter | accept | vector |
| A12 | any value of the counter | accept in 1.6.0 | vector |
| A13 | the same response twice, the response of an earlier attempt | refuse | CI |
| | two responses at the same time | accept one at most | CI |
| A14 | a response after the deadline or after a cancel | refuse | CI |
| A15 | the key was removed after the request | refuse | CI |
| A16 | every length field too short, too long, or past the end | refuse, and nothing is cut off | CI |

## Registration

| # | Case | Expected | Test |
| --- | --- | --- | --- |
| R1 | a host asks for a registration | It needs `root` on Linux and an approval in Tray. Tray names the account and says that this is a registration. | CI |
| R2 | the response goes to another host, account or connection | refuse | CI |
| R3 | the test approval with the new key is refused, cancelled or late | Nothing is saved. The old state stays. | CI |
| R4 | the test approval is used as a login, or a login as the test approval | refuse | vector |
| E1 | a valid registration and a valid test approval | The key is saved, without attestation. | vector, CI |
| E2 | flags other than `0x45`, another RP ID | refuse | vector |
| E3 | another algorithm, a COSE key other than the canonical 77 bytes, a point that is not on the curve | refuse | vector |
| E4 | a credential ID that is empty, has more than 1023 bytes or does not fit its length | refuse | vector |
| | a credential ID that is known for any account | refuse | CI |
| E5 | a registration that is unknown, expired or used | refuse | CI |
| E6 | add and remove a Hello key | The card binding file does not change by a single byte. | CI |
| E7 | the file has another owner or mode, or a write is interrupted | Refuse, and the old or the new file is complete. | CI |
| E8 | a second key for the same account and the same name of the reader host, also if that host has a new key | refuse until the first one is revoked | CI |
| E9 | any AAGUID, any counter | Accept in 1.6.0. They prove nothing. | vector |
| E10 | a credential ID of 1 or of 1023 bytes | accept | vector |

## Person and display

| # | Case | Expected | Test |
| --- | --- | --- | --- |
| U1 | Enter or Space right after the window opens | Nothing. **Approve** has no initial focus. | CI |
| U2 | before **Approve**, after **Reject**, after closing the window | no Hello prompt | CI |
| U3 | cancel in the Hello prompt | The request ends. No second prompt, no wait for a card. | person |
| U4 | deadline, Ctrl+C or a lost connection while the prompt is open | Tray asks Windows to close the prompt, by its own clock. It always refuses a late result. | CI |
| | the same at a real computer | Measure whether the prompt disappears. If it stays open, its result is still refused. | person |
| U5 | locked session, user switch, remote desktop, Tray closed | refuse without a prompt | person |
| U6 | a card on the reader during a Hello request | Nobody reads the card. | CI |
| U7 | the digest of the operation does not match | Tray gets no challenge. No prompt. | CI |
| U8 | Recent Activity, logs, diagnostics | no credential ID, challenge, signature or code | CI |
| U9 | a click or key on **Approve** within a second after the window opens | Nothing. The click was meant for another window. | CI |
| U10 | a second request while one is open | `409` as today | CI |
| U11 | text on the terminal and in Tray | It names the method, and every failure has its own message. | CI |
| U12 | the person cancels, or Tray closes the prompt | Windows gives the same error for both. Tray remembers the reason and shows the right one. | CI |
| U13 | a passkey manager is installed as a plug-in | The prompt is the built-in Windows Hello. | person |
| U14 | PIN and biometrics within the time limit for Hello | There is enough time. The trial needed about 6 seconds for the PIN alone. | person |

## Tray and the proxy on one computer

| # | Case | Expected | Test |
| --- | --- | --- | --- |
| L1 | a proof or a command from any process but the Tray that started the proxy | refuse | CI |
| L2 | a proof with the number of another request | refuse | CI |
| L3 | Tray starts again while a request is open | The request ends. | CI |

## TPM policy, 1.7.0

There are two ways to do this. Enabling TPM policy in 1.7.0 still requires the owner's release decision.

- **The Hello key has TPM evidence of its own** (T1 to T11). In the trial Windows signed this
  evidence with SHA-1, which is refused, so no computer is known where this works.
- **A separate Pyloros key in the TPM** signs every approval in addition to the Hello key
  (K1 to K14). This is the preferred design for 1.7.0, validated in the Windows 11 hardware trial
  (`#175#issuecomment-8306343406`) and documented in
  [hello-approval.md](hello-approval.md#a-separate-key-in-the-tpm-170).

### Evidence for the Hello key

| # | Case | Expected | Test |
| --- | --- | --- | --- |
| T1 | a TPM key with trusted evidence for exactly this key | accept | vector, person |
| T2 | a software key, no attestation, self attestation | refuse | vector |
| T3 | an unknown root, a certificate that is not valid at registration | refuse | vector |
| T4 | valid evidence for another key or another registration | refuse | vector |
| T5 | a key that was registered with 1.6.0 | refuse until it is registered again | CI |
| T6 | a valid proof, but the key has no accepted evidence | refuse | CI |
| T7 | a valid proof after the key was removed | refuse | CI |
| T8 | `fixedTPM`, `fixedParent`, `sensitiveDataOrigin` or `sign` missing, `restricted` or `decrypt` set | refuse | vector |
| T9 | a chain to a root that is not pinned here, although the system trusts it | refuse | vector |
| T10 | evidence signed with SHA-1 | refuse | vector |
| T11 | another version than `2.0`, too many or too large certificates | refuse, and nothing is cut off | vector |

### A separate key in the TPM

Three keys of the TPM take part, and Linux checks each of them on its own:

- the **endorsement key** (EK), which belongs to the TPM itself
- the **attestation key** (AIK), which signs what the TPM says about its other keys
- the **Pyloros key**, which signs approvals

Linux encrypts a secret for the EK and the AIK together. Only a TPM that has both can return
it.

| # | Case | Expected | Test |
| --- | --- | --- | --- |
| K1 | an EK whose fingerprint `root` has confirmed on Linux | The EK is trusted. The checks from K5 on follow. | CI, person |
| K2 | an EK that nobody has confirmed, also at the first registration | Refuse. The tool shows the fingerprint and asks `root` to compare it with the one that Windows shows on the computer itself. | CI, person |
| K3 | a certificate is required as well, and it leads from this EK to a pinned TPM manufacturer | as K1 | vector |
| K4 | a certificate is required, but it is missing, belongs to another EK or leads to another root | refuse, also with a confirmed fingerprint | vector |
| K5 | the AIK is not `restricted`, everything else is right | Refuse before any secret is sent. Such a key also signs false statements. | vector |
| K6 | the AIK lacks `sign`, `fixedTPM`, `fixedParent` or `sensitiveDataOrigin`, has `decrypt`, does not sign with RSASSA and SHA-256, or has another `nameAlg` than SHA-256 | refuse | vector |
| K7 | the message from Windows also has a name for the AIK | Refuse. Linux calculates the name from the public area that it has checked, and the format has no field for another one. | CI |
| K8 | the secret is wrong, late, used before or from another connection | refuse | CI |
| K9 | evidence for another Pyloros key or another registration, or signed by another AIK | refuse | vector |
| | a statement with a right signature of the AIK, but without the mark `TPM_GENERATED` or of another type than `certify` | Refuse. A restricted key signs foreign data too, unless it starts with this mark. | vector |
| K10 | the Pyloros key breaks a rule of T8, has another `nameAlg` than SHA-256, or is the AIK itself | refuse | vector |
| K11 | a login with both signatures, for the same attempt on the same connection, by the two keys that are stored together for the account | accept | CI, person |
| K12 | one of the two signatures is missing or wrong, or belongs to another attempt, connection or pair of keys | refuse | CI |
| K13 | a signature of the Pyloros key without the label for approvals | refuse | vector |
| K14 | the reader host supports Hello only | Refuse. The Hello proof alone is never enough. | CI |

## Before a release

- **D1:** documents, windows and logs of 1.6.0 never say "TPM", "hardware-bound" or
  "device-bound" about a Hello key. Linux cannot check it.
- **D2:** with a separate TPM key, 1.7.0 may say that the approval came from the registered
  computer. It never says that the Hello key is in the TPM, or that the TPM saw a person. The
  guide explains what the fingerprint of K1 proves. `root` reads it on the Windows computer
  itself, so nobody can exchange the EK on the way to Linux. But a Windows that somebody
  controls already during the registration can show the EK of a TPM in software, and only K3
  notices that. Without K3 the guide says "the TPM that Windows showed at the registration".
- **F1:** the parsers of the proof and of the attestation are fuzz targets. Arbitrary bytes
  never crash them.
- **One session with a person:** register, approve with the PIN, approve with biometrics,
  **Reject**, cancel in the prompt, let the time run out, approve with the card reader
  unplugged, and one normal login with a card.
