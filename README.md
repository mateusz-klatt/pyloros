# Pyloros

Pyloros is a C++ project for NFC authentication on Linux. Its CLI,
`pylorosctl`, checks an ACS ACR1252U contactless reader on Linux, Windows or macOS.
The experimental Linux-PAM module verifies a contactless token against the
binding for a local account — supporting cryptographic challenge signatures
from **Mastercard CDA** (including Walletmor), **Visa qVSDC fDDA v1**, and
**PIV ECDSA P-256** (slot `9E`) interchangeably on the same account, as well
as legacy card UID bindings. The example PAM service requires both the
enrolled token and the account password. A card UID can be copied; use
cryptographic token bindings for authentication.

## Build and test

On Ubuntu, install the compiler, CMake, OpenSSL and PC/SC development files:

```sh
sudo apt install build-essential cmake pkg-config libpcsclite-dev libpam0g-dev libpam-modules libssl-dev
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

On Windows, use Visual Studio 2022 with the Desktop development with C++
workload, the Windows SDK and 64-bit OpenSSL 3 or newer. Point CMake at the
OpenSSL installation if it is outside the standard search paths.

```powershell
cmake -S . -B build -G "Visual Studio 17 2022" -A x64 "-DOPENSSL_ROOT_DIR=$env:ProgramFiles/OpenSSL"
cmake --build build --config Debug
ctest --test-dir build -C Debug --output-on-failure
```

On macOS, install the Xcode Command Line Tools, CMake and OpenSSL 3 or newer.
The build links against the PC/SC framework in the macOS SDK.

```sh
brew install openssl@3
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug "-DOPENSSL_ROOT_DIR=$(brew --prefix openssl@3)"
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

CTest exercises reader selection, response validation, command handling,
EMV signatures and PIV P-256 challenge signing/verification using synthetic data. On Linux it also checks binding storage and loads a test build
of the module through Linux-PAM (1.4 or newer) using a private service directory
and simulated card responses. The suite runs as an ordinary user without a
reader. Use `-DPYLOROS_BUILD_PAM=OFF` for a Linux build without PAM dependencies.

Changes to the default branch go through pull requests. On Linux, Windows and
macOS, CI requires tests to exercise every executable line and both outcomes of
every source condition reported by LLVM for that platform. Linux and Windows
also check line coverage with GCC. SonarQube Cloud receives the Linux GCC
report with compiler-generated exception and non-code branches filtered. CI
requires the Sonar quality gate to pass, zero findings of any severity
(including accepted and deferred issues), and zero security hotspots awaiting review.

## Try a reader

For physical reads on Ubuntu, install `pcscd` and `libccid` and start the
PC/SC service. A reader connected to Windows can be used directly with the
Windows executable, `build\Debug\pylorosctl.exe`.

```sh
./build/pylorosctl readers
./build/pylorosctl uid
```

Place a contactless test card on the reader before running `uid`. The command
selects the ACR1252 contactless slot by name, sends one Get UID command and
checks the status word and UID length. A successful read prints a line such as
`UID read successfully (7 bytes).`

If several readers match, pass the exact contactless slot name from `readers`:

```sh
./build/pylorosctl uid --reader "ACS ACR1252 1S CL Reader PICC 0"
```

The command recognizes slot names marked `PICC` or `Contactless`.
Exit status `0` means the command succeeded, `1` indicates an operational
error, and `2` indicates invalid arguments.

On Linux, PC/SC status `0x8010006a` indicates that access was denied. On hosts
using pcsc-lite with polkit, ask the administrator to check the session's access
to the daemon and to the card. The upstream policy allows active local sessions
by default. [pcsc-lite polkit policy](https://github.com/LudovicRousseau/PCSC/blob/master/doc/org.debian.pcsc-lite.policy)

## Try the Linux PAM prototype

The automated PAM tests run with `ctest`. For a manual trial on a Linux host
with a local reader, use a test card and a local Unix account that has a
password. Run the PAM test host with root access to the binding store. The
enrolled account can be an ordinary user. See the [PAM binding-store access model](docs/pam-binding-access.md).

The following commands install a dedicated `pyloros-test` service using the
default CMake prefix of `/usr/local`.

```sh
sudo apt install pamtester pcscd libccid
sudo cmake --install build
sudo install -d -o root -g root -m 0700 /etc/security/pyloros
sudo install -o root -g root -m 0644 examples/pam.d/pyloros-test /etc/pam.d/pyloros-test
# 1. Extract public keys from your tokens (read-only; add --print-kind to print the kind on stderr):
#    Walletmor / Mastercard or Visa:  pylorosctl emv export-key --print-kind > card.pem
#    YubiKey PIV slot 9E:             pylorosctl piv export-key --print-kind > yubikey.pem
#                                     (or: ykman piv keys export 9e yubikey.pem)
# 2. Enroll one or more cryptographic keys on the account (live proof on local reader,
#    or pass --offline on a remote sudo host that has no local NFC reader):
sudo /usr/local/bin/pylorosctl enroll-key "$(id -un)" emv-mastercard-cda card.pem
sudo /usr/local/bin/pylorosctl enroll-key "$(id -un)" piv-p256 yubikey.pem --add
sudo /usr/local/bin/pylorosctl enroll-key "$(id -un)" emv-visa-fdda visa.pem --add
# Legacy single-PIV or legacy UID enrollment remain supported:
# sudo /usr/local/bin/pylorosctl enroll-piv "$(id -un)" yubikey.pem
# sudo /usr/local/bin/pylorosctl enroll "$(id -un)"
sudo pamtester pyloros-test "$(id -un)" authenticate
```

Place the token or card on the reader before live enrollment. For local
cryptographic PAM authentication (`pam_pyloros.so [reader=...] [timeout_ms=15000]`),
`pam_pyloros.so` uses `PilotReader` to require a fresh card presentation within
the configured deadline (`100..60000` ms, default `15000` ms): if a card is
already resting on the reader when authentication starts, remove it and present
it again. Enrollment creates one private file per account under
`/etc/security/pyloros` (`root:root`, `0600`) and refuses to replace an
existing binding unless `--add` is passed to append another cryptographic key
to an existing key binding. Removing that account's binding file revokes all
enrolled tokens for the account. Supported account names are up to 32 ASCII
letters, digits, underscores, dots or hyphens and must start with a letter,
digit or underscore.

### Multi-token cryptographic authentication (`enroll-key`, `enroll-piv`)

An account can enroll up to 16 public keys across `piv-p256`,
`emv-mastercard-cda` (such as a Walletmor implant or Mastercard card), and
`emv-visa-fdda` (Visa card as a poor-man's HSM). On each local PAM attempt,
`pam_pyloros.so` generates a fresh 32-byte random challenge, waits for one fresh
card presentation on the selected PC/SC reader via `PilotReader` (bounded by
`timeout_ms`, default `15000` ms), auto-detects the presented token in one
exclusive PC/SC session (trying PIV first, then EMV Mastercard CDA / Visa fDDA
without needing scheme CA keys on the reader), and verifies the returned
signature locally against every enrolled public key for that account.

- **Message formats:**
  - **PIV P-256 (`piv-p256`):** prepends the 30-byte versioned domain-separation
    prefix `"Pyloros PIV authentication v1\0"` to the fresh 32-byte random
    challenge (62 bytes total), hashes with SHA-256, and requests an ECDSA P-256
    (`0x11`) signature from PIV slot `9E` using short APDUs.
  - **EMV Mastercard CDA (`emv-mastercard-cda`) and Visa fDDA (`emv-visa-fdda`):**
    deterministically derives the 4-byte EMV Unpredictable Number from the fresh
    32-byte challenge (`SHA-256("Pyloros EMV authentication v1\0" || challenge)[0..4]`)
    and verifies the chip's RSA dynamic signature offline against the enrolled
    ICC public key. Because EMV chips mandate a 32-bit challenge and RSA/SHA-1,
    always pair EMV tokens with single-use short deadlines and the account
    password as a second factor.
  See [Dedicated NFC PIV token verification](docs/piv-verification.md) and
  [Remote reader pilot](docs/remote-reader.md).
- **Binding formats and UID migration:** legacy UID bindings store raw 4-, 7-
  or 10-byte UIDs. Single-PIV bindings created by `enroll-piv` store a 77-byte
  `"PYLOROSPIV1\0"` + 65-byte uncompressed SEC1 P-256 record. Multi-key bindings
  created by `enroll-key` store a `PYLOROSKEYS1` text record listing up to 16
  canonical `piv-p256`, `emv-mastercard-cda`, and `emv-visa-fdda` public keys.
  `--add` atomically upgrades an existing 77-byte `PYLOROSPIV1` file to
  `PYLOROSKEYS1` and refuses to overwrite a legacy UID binding. Cryptographic
  accounts never fall back to UID comparison. To move an account from a UID
  binding to cryptographic keys, remove `/etc/security/pyloros/<user>` (PAM
  fails closed while no binding exists) and run `pylorosctl enroll-key` or
  `pylorosctl enroll-piv`.
- **Slot `9E` possession model:** slot `9E` with PIN policy `never` proves
  physical possession of the token within reader range without a PIN prompt.
  Keep the account password (`auth required pam_unix.so`) as the second factor
  in `examples/pam.d/pyloros-test`. A PIN-protected slot (such as `9A`) will
  be evaluated separately.
- **Token firmware guidance:** YubiKey 5 firmware versions before `5.7.0`
  (including firmware `5.4.3` used for protocol verification in
  [#12](https://github.com/mateusz-klatt/pyloros/issues/12)) are affected by
  EUCLEAK (CVE-2024-45678,
  [YSA-2024-03](https://www.yubico.com/support/security-advisories/ysa-2024-03/)).
  Use firmware `5.4.3` only for protocol and NFC compatibility testing; use
  unaffected firmware (`5.7.0` or newer) for deployment.

### Legacy UID enrollment (`enroll`)

Some Type A cards generate a new four-byte UID when powered up. Enrollment
rejects a confirmed random UID when the ACR1252U firmware supplies card
technology data. If a reader lacks this feature, use a test card with a known
stable UID. [ACS reader API, §5.2.2.2](https://www.acs.com.hk/download-manual/7131/API-ACR1252U-CN-1.16.pdf#page=25)
[NXP UID guidance, §2.1.1](https://www.nxp.com/docs/en/application-note/AN10927.pdf#page=5)

### Remote `sudo` / PAM over HTTPS mTLS proxy (`remote=`)

On the host attached to the physical NFC reader (Linux, Windows, or macOS),
export each token's public key (`pylorosctl emv export-key --print-kind` for
Mastercard CDA / Walletmor or Visa fDDA; `pylorosctl piv export-key --print-kind`
for PIV slot `9E`), validate `proxy.conf`, and run the stateless HTTPS mTLS
reader proxy:

```sh
pylorosctl serve-proxy --config /etc/pyloros/proxy.conf --check-config
pylorosctl serve-proxy --config /etc/pyloros/proxy.conf
```

On each remote Linux host that has no local NFC reader, enroll one or more
exported cryptographic public keys offline (`--offline`, `--add`) in
`/etc/security/pyloros/<user>` and configure `pam_pyloros.so` to request signed
proofs from the proxy:

```ini
# /etc/security/pyloros/remote.conf (root:root, mode 0600)
connect_host = reader.home.internal
port = 8443
server_dns_name = reader.home.internal
host_header = reader.home.internal:8443
ca_cert = /etc/security/pyloros/ca.pem
client_cert = /etc/security/pyloros/client.pem
client_key = /etc/security/pyloros/client.key
timeout_ms = 5000
```

```text
auth required /usr/local/lib/pyloros/pam_pyloros.so remote=/etc/security/pyloros/remote.conf
auth required pam_unix.so
```

Remote mode requires an absolute config path (`remote=/...`), rejects legacy UID
bindings (cryptographic keys only), enforces TLS 1.3 with private CA and exact
RFC 9525 DNS SAN matching without wildcards, and verifies each returned proof
(`piv-p256`, `emv-mastercard-cda`, or `emv-visa-fdda`) locally against the
target account's enrolled public keys. The remote reader proxy holds no account
bindings or private token keys. See [Remote reader pilot](docs/remote-reader.md).

### Reader selection and PAM logging

With one ACR1252 contactless slot, leave reader selection on automatic.
PC/SC can change the numeric suffixes when you reconnect the device.
With multiple readers, pass the current full slot name from `pylorosctl readers` to
`--reader` at enrollment. In the `pyloros-test` PAM file, wrap the whole
`reader=…` argument in square brackets to preserve spaces. Within the reader
name, keep each `[` literal and write each `]` as `\]`. The final unescaped
`]` ends the argument. For the Linux ACR1252 PICC slot, the module line is

```text
auth required /usr/local/lib/pyloros/pam_pyloros.so [reader=ACS ACR1252 Dual Reader [ACR1252 Dual Reader PICC\] 00 00]
```

The two `required` entries in `pyloros-test` make authentication fail if
either check fails. See the [Linux-PAM configuration manual](https://man7.org/linux/man-pages/man5/pam.conf.5.html).

The module sends operational warnings to the system log for invalid options,
failed card reads, binding store errors and token signature verification
failures. These warnings are static strings that omit account names, public
keys, challenges, signatures and card identifiers, and remain available to
administrators even when a PAM service such as `sudo` requests silent operation.

## Try the EMV challenge demo

Use an expired test card on the ACR1252 contactless slot. The demo supports
first-cryptogram Mastercard CDA and Visa qVSDC fDDA v1 when the card returns
an ARQC. It uses zero-amount local EMV exchanges. The card can update its
transaction counter even though the reader sends no authorization request
to a payment network.

At enrollment, export the card public key as a PEM file and give the client
a trusted copy. The command writes PEM to standard output and reports the RSA
key size on standard error. The demo verifies the issuer and card certificate
signatures with known CA keys and requires RSA moduli of at least 1024 bits.
It accepts archived certificates for the physical demo.

```sh
./build/pylorosctl emv export-key > card-public.pem
```

Generate a fresh challenge on the verifier. Return the challenge to the
machine with the reader and run `prove` there. Send the resulting proof to
the verifier, which uses its saved challenge and previously enrolled key.
`verify` works without a reader.

```sh
challenge=$(./build/pylorosctl emv challenge)
./build/pylorosctl emv prove "$challenge" > proof.txt
./build/pylorosctl emv verify card-public.pem "$challenge" proof.txt
```

The verifier checks that the card signed its four-byte challenge. The reader
also checks the original CDA transaction digest before returning the proof.
The exported proof omits card account records and the CDA transaction input.
Use each challenge once. The 32-bit challenge and legacy EMV RSA profiles
are for demonstration. These RSA formats specify SHA-1 for verification. The
Sonar exception for that operation applies only to the EMV digest source file.
The PAM prototype uses the multi-token (`enroll-key` / `enroll-piv`) or legacy
UID bindings described above.

The bundled roots cover [Mastercard M/Chip index 06](https://www.mastercard.us/content/dam/mccom/en-us/issuers/Documents/mchip-payment-system-public-keys-12042018.pdf#page=2),
[archived Visa index 08](https://www.eftlabs.com/knowledge-base/list-of-ca-public-keys),
and [Visa index 09](https://docs.worldpay.com/assets/pdf/EMVNetworkKeys_Production3.pdf#page=4).

## Try the loopback HTTP prototype

Run the standalone example with Python 3 and the `cryptography` package
(`python3-cryptography` on Ubuntu).

```sh
python3 -B examples/loopback/loopback.py
python3 -B examples/loopback/test_loopback.py
```

The example starts a simulated Ed25519 signer on `127.0.0.1` with an ephemeral
test key. The client sends a 32-byte random challenge over HTTP and verifies the
response with the test public key it received before the exchange. A challenge
expires after five seconds and the first verification attempt consumes it. The example runs
without a reader or changes to the PAM configuration and stops its server on
exit. Remote transport and host authentication are tracked in [#14](https://github.com/mateusz-klatt/pyloros/issues/14).

## Roadmap

[Remote reader access](https://github.com/mateusz-klatt/pyloros/issues/14)
will define authenticated host identities, request deadlines and single-use
challenge handling before EMV is used with PAM.
