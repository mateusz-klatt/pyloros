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
| A9 | the user handle of another account, or one that is empty or has more than 64 bytes | refuse | CI |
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
| E8 | a second key for the same account and reader host | refuse until the first one is removed | CI |
| E9 | any AAGUID, any counter | Accept. They prove nothing. | vector |
| E10 | a credential ID of 1 or of 1023 bytes | accept | vector |

## Person and display

| # | Case | Expected | Test |
| --- | --- | --- | --- |
| U1 | Enter or Space right after the window opens | Nothing. **Approve** has no initial focus. | CI |
| U2 | before **Approve**, after **Reject**, after closing the window | no Hello prompt | CI |
| U3 | cancel in the Hello prompt | The request ends. No second prompt, no wait for a card. | person |
| U4 | deadline, Ctrl+C or a lost connection while the prompt is open | Tray closes the prompt by its own clock. A late result is refused. | person |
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
| T10 | evidence signed with SHA-1 | Refuse. The trial on Windows 11 gave such evidence, so this policy has no supported platform yet. | vector |
| T11 | another version than `2.0`, too many or too large certificates | refuse, and nothing is cut off | vector |

## Before a release

- **D1:** documents, windows and logs of 1.6.0 never say "TPM", "hardware-bound" or
  "device-bound" about a Hello key. Linux cannot check it.
- **F1:** the check of the proof and the parser of the attestation are fuzz targets.
- **One session with a person:** register, approve with the PIN, approve with biometrics,
  **Reject**, cancel in the prompt, let the time run out, approve with the card reader
  unplugged, and one normal login with a card.
