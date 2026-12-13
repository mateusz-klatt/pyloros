# Dedicated NFC PIV token verification

The hardware pilot uses a dedicated, developer-controlled NFC PIV token with
a test key instead of the offline EMV demonstration profile. Milestone
[#12](https://github.com/mateusz-klatt/pyloros/issues/12) requires establishing
a known-good challenge signature over USB first, then verifying the exact same
operation over NFC through the ACS ACR1252U contactless slot (`PICC`). The
NFC check is the acceptance criterion for this milestone.

Authentication framing and client-side verification rules carry forward from
[the remote reader contract](remote-reader.md): each attempt uses a fresh
32-byte random challenge inside a versioned Pyloros authentication message,
and the client verifies the signature independently against a locally enrolled
public key.

## Transport and algorithm profile

`pyloros::with_card` in `src/pcsc.cpp` enforces short command APDUs (at most
261 bytes) and reads at most 258 response bytes without command chaining
(`CLA=0x10`) or `GET RESPONSE` (`00 C0 00 00 Le`, `SW1=0x61`).

- **ECDSA P-256 (`0x11`)** is the primary candidate profile. Selecting the PIV
  application (`00 A4 04 00 0B A0 00 00 03 08 00 00 10 00 01 00 00`) and
  sending `GENERAL AUTHENTICATE` (`00 87 11 <slot>`) over a 32-byte SHA-256
  digest inside the `7C` Dynamic Authentication Template (`82 00` + `81 20`)
  fits in one short command APDU and returns a DER signature (~70–72 bytes in
  `7C`/`82`) in one short response.
- **ECDSA P-384 (`0x14`)** (48-byte SHA-384 digest, ~104-byte DER signature)
  also fits in one short APDU exchange if preferred for a specific token.
- **RSA-2048 (`0x07`)** `GENERAL AUTHENTICATE` (>255-byte command data and
  >256-byte response) and on-card X.509 certificate reads via `GET DATA`
  (`5FC105` / `5FC101`) exceed short APDU limits and require command chaining
  and `61 xx` `GET RESPONSE` handling in `src/pcsc.cpp` before use.

See [NIST SP 800-73-5 Part 1](https://csrc.nist.gov/pubs/sp/800/73/pt1/5/final),
[NIST SP 800-73-5 Part 2](https://csrc.nist.gov/pubs/sp/800/73/pt2/5/final),
and the [ACS ACR1252U API manual](https://www.acs.com.hk/download-manual/7131/API-ACR1252U-CN-1.16.pdf).

## Slot and policy selection

Before running the acceptance matrix, record the token's exact hardware model,
firmware version, ATR/ATS, and effective slot policies over both USB and NFC:

- **Slot `9E` (Card Authentication)**: defined by NIST SP 800-73 for
  authentication without `VERIFY` PIN, matching contactless tap-to-authenticate
  flows. Confirm whether the candidate token allows `9E` over NFC and whether
  its touch policy behaves differently over NFC than over USB.
- **Slot `9A` (PIV Authentication)**: requires `VERIFY` (`00 20 00 80`) unless
  the token supports a custom key PIN policy. If `9A` is chosen, document how
  PIN verification and retry limits interact with Linux-PAM and contactless
  presentation in [the card presentation contract](card-presentation.md).

Use a dedicated test keypair generated on the token solely for Pyloros testing,
and export its public key (`SPKI`/PEM) to the verifier out of band.

## Verification matrix

Run Stage A over USB to establish a known-good signature, then run Stage B
and Stage C over NFC on the ACS ACR1252U (`PICC` slot) under `pcsc-lite`.

| ID | Interface | Scenario | Expected result |
| --- | --- | --- | --- |
| `PIV-01` | USB | `SELECT` PIV AID and `GENERAL AUTHENTICATE` on a fresh 32-byte challenge with the test key | Status `90 00`; `7C`/`82` DER signature verifies with OpenSSL `EVP_DigestVerify` against the enrolled public key. |
| `PIV-02` | NFC (ACR1252U) | Identical `SELECT` and `GENERAL AUTHENTICATE` flow over the ACR1252U `PICC` slot | Status `90 00`; signature verifies independently with the exact same client verifier and enrolled public key. |
| `PIV-03` | NFC (ACR1252U) | Ten consecutive fresh 32-byte challenges across repeated card presentations | 10/10 verified; record per-operation latency and confirm no RF drop or stale-slot failure. |
| `PIV-04` | USB / NFC | Verify a signature over the raw 32-byte challenge without the versioned Pyloros context prefix | Rejected by the client verifier (domain separation enforced). |
| `PIV-05` | USB / NFC | Flip one bit in the returned signature bytes | Rejected by the client verifier. |
| `PIV-06` | USB / NFC | Verify a valid signature against a different pending challenge | Rejected by the client verifier. |
| `PIV-07` | USB / NFC | Verify a valid signature against a different enrolled public key or slot key | Rejected by the client verifier. |
| `PIV-08` | NFC (ACR1252U) | Present a non-PIV contactless card (e.g., MIFARE/EMV test card) | `SELECT` returns `6A 82` (or non-`90 00`); operation fails cleanly with zero verified output. |
| `PIV-09` | NFC (ACR1252U) | Remove token mid-exchange or trigger a mute/unusable contactless response | Fails cleanly; reader recovers for the next attempt per [pcsc-deadline.md](pcsc-deadline.md). |
| `PIV-10` | USB / NFC | Invoke `GENERAL AUTHENTICATE` on a PIN-protected slot without prior `VERIFY` | Card returns `69 82`; operation fails cleanly without incrementing failure state silently. |
| `PIV-11` | USB / NFC | Inspect operational logs and command output from both success and failure runs | Outcomes are recorded without PINs, challenges, signatures, or raw card records. |

## Evidence required to close #12

Record the following in [#12](https://github.com/mateusz-klatt/pyloros/issues/12)
before marking hardware verification complete:

1. Token model, firmware version, selected slot (`9E` or `9A`), algorithm ID,
   and observed PIN/touch behavior over USB vs NFC.
2. ACR1252U firmware version, Linux `pcsc-lite`/`libccid` versions, and the
   exact `PICC` reader slot name.
3. Pass/fail results and latency notes for `PIV-01` through `PIV-11`, with
   independent client-side verification output for both USB (`PIV-01`) and
   NFC (`PIV-02`/`PIV-03`).
4. Decision on whether short-APDU ECDSA (`0x11`/`0x14`) suffices or whether
   `src/pcsc.cpp` needs command chaining and `61 xx` `GET RESPONSE` support.
