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
- **RSA-2048 (`0x07`)** `GENERAL AUTHENTICATE` (`>255`-byte command data and
  `>256`-byte response) exceeds short APDU limits and requires command chaining
  in `src/pcsc.cpp` before use. For read-only public-key export from slot `9E`,
  `pylorosctl piv export-key` (`src/piv.cpp`) already implements bounded
  `61 xx` `GET RESPONSE` chaining over `GET DATA` (`5FC101`) with automatic
  read-only fallback to Yubico `GET METADATA` (`00 F7 00 9E 00`) when no
  on-card X.509 certificate is stored in slot `9E`.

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

## Recorded hardware results (2026-12-13)

Initial USB and NFC hardware verification ran against a dedicated test key
generated on a YubiKey 5C NFC with no serial numbers, UIDs, CHUIDs,
challenges, or signatures recorded.

- **Token**: YubiKey 5C NFC, firmware `5.4.3`, PIV enabled on USB and NFC;
  slot `9E` (`CARD_AUTH`), ECDSA P-256 (`0x11`), `PIN policy: NEVER`,
  `Touch policy: NEVER`.
- **Reader and Linux stack (NFC)**: ACS ACR1252U (`072f:223b`,
  `bcdDevice 1.11`), slot
  `ACS ACR1252 Dual Reader [ACR1252 Dual Reader PICC] 00 00`, protocol `T=1`,
  `pcscd 2.4.1-1`, `libccid 1.7.1-1`.
- **Framing and APDU sizes**: 30-byte context prefix
  `Pyloros PIV authentication v1\0` followed by a fresh 32-byte random
  challenge, hashed with SHA-256. `SELECT` PIV AID was 17 bytes (`21` bytes
  returned, `90 00`); `GENERAL AUTHENTICATE` was 44 bytes (`76–78` bytes
  returned containing a `70–72` byte DER signature in `7C`/`82`, `90 00`).
  Both transports fit short APDUs with zero command chaining and zero
  `61 xx` `GET RESPONSE` exchanges.
- **Observed latency**:
  - **USB (Windows WinSCard)**: `GENERAL AUTHENTICATE` took `70.0 ms`.
  - **Seated NFC (ACR1252U, fresh PC/SC sessions while resting on pad)**:
    `GENERAL AUTHENTICATE` averaged `101.4 ms` (`101.2–101.9 ms`; full
    connect-to-disconnect `112.0–203.6 ms`, median `115.1 ms`).
  - **Physical remove-and-re-present NFC (`PIV-03`, 10 verified cold-RF
    cycles)**: `connect` `5.4–6.7 ms` (median `5.8 ms`), cold `SELECT`
    `260.1–446.5 ms` (median `372.0 ms`), `GENERAL AUTHENTICATE`
    `84.4–126.8 ms` (median `101.2 ms`), OpenSSL `verify` `9.5–12.0 ms`
    (median `10.5 ms`), total **`363.4–579.3 ms` (median `501.1 ms`)**.
- **Early-lift failures and recovery (`PIV-03` / `PIV-09`)**: across the
  remove-and-re-present trials, **7 early-lift presentations** (6 in the main
  run before holding ~0.5–0.6 s, plus 1 in an initial run) ended with
  `SCardTransmit` status `0x80100016` (`SCARD_E_NOT_TRANSACTED`) because the
  token left the RF field before cold `SELECT` and signing completed. Every
  `0x80100016` failed cleanly without hanging the reader or leaving a stale
  slot and recovered immediately on the next `EMPTY` → `PRESENT` cycle. Once
  held for roughly `0.6 s`, cycles 2–10 passed 9/9 consecutively on first tap
  with zero RF errors.
- **Matrix status**:
  - **Pass**: `PIV-01` (USB), `PIV-02` (seated NFC via ACR1252U: 5/5 and
    10/10 fresh challenges verified), `PIV-03` (10 verified physical
    remove-and-re-present cycles on ACR1252U alongside 7 early-lift
    `0x80100016` failures that recovered cleanly; requires holding the token
    ~0.6 s for cold RF), `PIV-04` (domain separation on USB and NFC),
    `PIV-05` (tampered signature on USB and NFC), `PIV-06` (wrong challenge
    on USB and NFC), `PIV-07` (wrong public key on USB and NFC), `PIV-11`
    (log and output hygiene).
  - **Partial**: `PIV-09` (mid-exchange removal during cold `SELECT`/signing
    failed cleanly with `0x80100016` and recovered on the next presentation
    across 7 early lifts; mute/unusable contactless card branch not observed,
    `mute_events=0`).
  - **Not run**: `PIV-08` (non-PIV contactless card), `PIV-10` (PIN-protected
    slot without `VERIFY`).
- **Deployment advisory**: YubiKey 5 firmware prior to `5.7.0` is affected by
  EUCLEAK (CVE-2024-45678,
  [Yubico Security Advisory YSA-2024-03](https://www.yubico.com/support/security-advisories/ysa-2024-03/)).
  This firmware `5.4.3` token is suitable for protocol and NFC compatibility
  testing only, not as a deployment recommendation; production ECDSA tokens
  should use unaffected firmware (`5.7.0` or later).

## Local Linux-PAM integration (#43)

Local PIV authentication reuses the exact framing verified above:

- **Signed message (62 bytes):** 30-byte ASCII context prefix with trailing NUL
  (`"Pyloros PIV authentication v1\0"`) concatenated with a fresh 32-byte
  random challenge generated per attempt. The host hashes the 62-byte message
  with SHA-256 and sends it inside `GENERAL AUTHENTICATE` (`00 87 11 9E 26
  7C 24 82 00 81 20 <32-byte SHA-256> 00`).
- **Binding format (77 bytes):** `/etc/security/pyloros/<user>` stores the
  12-byte versioned magic `"PYLOROSPIV1\0"` followed by the 65-byte canonical
  uncompressed SEC1 P-256 public key (`0x04 || X || Y`), under the existing
  `root:root` `0700`/`0600` atomic `linkat` rules. Legacy UID bindings remain
  raw 4-, 7- or 10-byte files.
- **No UID fallback and explicit migration:** `pam_pyloros.so` inspects the
  account's binding type first and never falls back to UID matching for a PIV
  account. Because enrollment refuses to overwrite an existing binding, moving
  an account from UID to cryptographic keys requires removing the old UID file,
  exporting the token's slot `9E` public key (`pylorosctl piv export-key >
  yubikey.pem`), and running `pylorosctl enroll-key <user> piv-p256
  yubikey.pem` (or `pylorosctl enroll-piv <user> yubikey.pem`), which verifies
  a live signature from the token before publishing the binding (unless
  `--offline` is passed on a remote host without a local reader).
- **Possession factor and firmware policy:** slot `9E` (`PIN=never`) proves
  token possession within contactless range and must remain paired with the
  account password (`auth required pam_unix.so`) in `examples/pam.d/pyloros-test`.
  Evaluate a PIN-protected slot (`9A`) separately. Deploy with unaffected
  firmware (`5.7.0` or later; `5.4.3` is affected by
  [YSA-2024-03](https://www.yubico.com/support/security-advisories/ysa-2024-03/)
  and is pilot-only).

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
