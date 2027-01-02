# Verifiable signed releases

Pyloros publishes signed CLI archives (`pylorosctl` / `pylorosctl.exe`) for
`linux_amd64`, `linux_arm64`, `darwin_arm64`, `darwin_amd64`, and `windows_amd64` together with
`LICENSE`, `NOTICE`, `THIRD_PARTY_NOTICES.md`, a Cosign-signed SHA-256 manifest
(`checksums.txt` + `checksums.txt.sigstore.json`), and GitHub build provenance
attestations.

On Linux (`linux_amd64` and `linux_arm64`), releases also publish separate PAM
module archives (`pyloros-pam_<version>_linux_amd64.tar.gz` and
`pyloros-pam_<version>_linux_arm64.tar.gz`) containing `lib/pyloros/pam_pyloros.so`
with `LICENSE`, `NOTICE`, and `THIRD_PARTY_NOTICES.md`, covered by the same
Cosign-signed `checksums.txt` and GitHub build provenance attestation. Unlike the
static-OpenSSL CLI and SDK archives, `pam_pyloros.so` links dynamically against the
host distribution's `libpam.so.0` (`LIBPAM_1.0`), `libpcsclite.so.1`,
`libssl.so.3`, and `libcrypto.so.3` (`OPENSSL_3.0.0`) so it shares the host PAM
process's OpenSSL runtime and receives distro OpenSSL security updates
automatically. Build and install from source on distributions older than the
Ubuntu 24.04 baseline (see the
[README](../README.md#build-and-install-from-source)).

## Runtime requirements

- `linux_amd64` / `linux_arm64`: glibc 2.38 or newer, `libstdc++.so.6` with
  `GLIBCXX_3.4.32`, and `libpcsclite.so.1`. Ubuntu 24.04 provides these
  dependencies. Build from source on Ubuntu 22.04, Debian 12, or RHEL 9.
- `darwin_arm64` (Apple silicon) / `darwin_amd64` (Intel): macOS 15 or newer on
  both architectures. The Intel files are built and tested on an Intel Mac, not
  under Rosetta.
- `windows_amd64`: Windows 10 or newer on x64 (static OpenSSL and MSVC runtime).

Both the CLI archives (`pylorosctl`) and the C library archives (`libpyloros`)
link OpenSSL 3 statically on every release platform, and downstream packages
(`pyloros-java`, `pyloros-dotnet`, and the `Pyloros.Tray` installer) redistribute
those binaries. Updating the embedded OpenSSL requires a rebuilt Pyloros release
(and corresponding downstream releases) according to the
[Static OpenSSL Security Rebuild Policy](../SECURITY.md#static-openssl-security-rebuild-policy).

### OpenSSL configuration file (`openssl.cnf`)

Only `libpyloros` disables automatic OpenSSL configuration loading. Keep this
table in mind when hardening a host or deciding whether `pylorosctl` should
also pass `OPENSSL_INIT_NO_LOAD_CONFIG` (tracked in `#144`):

| Binary | OpenSSL init | Default config path (overridable via `OPENSSL_CONF`) |
| --- | --- | --- |
| `libpyloros` (packaged SDK builds, `PYLOROS_PRIVATE_OPENSSL`) | `OPENSSL_INIT_NO_LOAD_CONFIG \| OPENSSL_INIT_NO_ATEXIT` ([`src/c_api_transport.cpp`](../src/c_api_transport.cpp)) | None — ignores `OPENSSL_CONF`, `OPENSSL_MODULES`, and host `openssl.cnf`. |
| `pylorosctl` (`linux_amd64` / `linux_arm64`) | Default OpenSSL init | `/usr/lib/ssl/openssl.cnf` (Ubuntu 24.04 static OpenSSL `OPENSSLDIR`). |
| `pylorosctl` (`windows_amd64`) | Default OpenSSL init | `C:\Program Files\Common Files\SSL\openssl.cnf` ([`windows_openssl.py`](../.github/scripts/windows_openssl.py), Administrators-only directory). |
| `pylorosctl` (`darwin_arm64` / `darwin_amd64`) | Default OpenSSL init | Homebrew `openssl@3` `OPENSSLDIR` (`/opt/homebrew/etc/openssl@3/openssl.cnf` on Apple silicon, `/usr/local/etc/openssl@3/openssl.cnf` on Intel). |
| `pam_pyloros.so` (`linux_amd64` / `linux_arm64`) | Host PAM process init (dynamic `libssl.so.3`) | Distribution default (for example `/usr/lib/ssl/openssl.cnf` on Debian/Ubuntu or `/etc/pki/tls/openssl.cnf` on RHEL/Fedora). |

On Linux and Windows, loading the system `openssl.cnf` lets an administrator
apply system-wide OpenSSL policy (for example stricter cipher or signature
rules). On macOS, check ownership and group permissions of the Homebrew prefix
(`ls -lde`). Leaving `OPENSSL_CONF` unset avoids redirecting `pylorosctl` to a
user-writable file.

## Upgrading from a pilot installation

If the pilot configured `/etc/pam.d/pyloros-test` with `remote=`, back up
that file and install the matching test services from [`examples/pam.d/`](../examples/pam.d/).
Use `pyloros-test` for a reader attached locally and `pyloros-remote-test`
for the remote proxy. The remote service reads
`/etc/pyloros/remote/remote.conf`. Keep its TLS files under
`/etc/pyloros/remote/` and keep account bindings under
`/etc/security/pyloros`. Follow the [remote-reader guide](remote-reader.md)
to validate the client configuration before testing the PAM stack. The
example services validate the Unix password before contacting the reader.

Use LF line endings for Linux PAM files, systemd units, and shell scripts.
When preparing those files from a Windows checkout, check that Git has
preserved LF before copying them to Linux. In the pilot, PAM service files
with CRLF failed to load `pam_unix.so`.

On a Windows reader host, review the private key's NTFS permissions when
reusing a pilot installation. Keep the key directory restricted to the
account running the proxy and `SYSTEM`, as in the
[Windows deployment example](../examples/windows/README.md#step-1--bootstrap-private-mtls-13-pki-and-configs).

Upgrade the remote client and reader proxy together. Pyloros `1.0.x` uses
protocol 2. Verify the setup with `pyloros-remote-test` before changing any
live PAM service. When the client and reader show the same code, present
the token and hold it in place until the result appears.

## Scope of the v1.0.0 hardware trial

On commit `e56d558`, the operator reported successful authentication for
PIV P-256, Mastercard CDA, and Visa fDDA in the remote, direct local, and
supervised local modes (A1, B1, C1). The remote logs also recorded a
password rejection (A0) and a signature mismatch against the enrolled keys
(the expected A6 rejection). A2 remains unconfirmed because its log entry
can also result from a code-display failure. The trial deferred A1a, A3–A5,
B2–B3, and C2–C3. See the [hardware trial checklist](hardware-trial.md).

## Supply-chain security model

The signing workflow ([`.github/workflows/release.yml`](../.github/workflows/release.yml))
follows the same isolated draft-release model used by Proxenos and Iris:

- **No tag-push trigger:** Real signed releases start only via
  `workflow_dispatch` on protected `master` with an explicit SemVer `version`
  input whose base `X.Y.Z` matches `CMakeLists.txt`.
- **Green CI required on the release commit:** `check-release` runs
  `.github/scripts/check_release_ci.py` to require that the latest `push` run
  of `.github/workflows/ci.yml` on `master` for the exact dispatched
  `GITHUB_SHA` completed successfully across all required jobs (`coverage` on
  Linux/Windows/macOS, `asan-ubsan`, `tsan`, and `sonar`) before building or
  signing starts.
- **Immutable release tag rulesets:**
  - `release tag creation` restricts creating `refs/tags/v*` to repository
    administrators.
  - `release tags` forbids updating or deleting `refs/tags/v*` for everyone
    (no bypass actors).
- **Protected `release` environment:** All platform code-signing secrets live
  exclusively in the GitHub `release` environment (never as repository-wide
  secrets), restricted to the `master` branch and requiring explicit approval
  from `mateusz-klatt` before any signing job receives credentials:
  - macOS Developer ID + Apple notarization: `MACOS_SIGN_P12`,
    `MACOS_SIGN_PASSWORD`, `MACOS_NOTARY_ISSUER_ID`, `MACOS_NOTARY_KEY_ID`,
    `MACOS_NOTARY_KEY` (`Developer ID Application: Mateusz Klatt (26MP7QQP95)`,
    renew before `2027-02-01`).
  - Windows Certum Authenticode: `CERTUM_EMAIL`, `CERTUM_OTP` (pinned
    thumbprint `9C837C68415187A72D88612BDF14FCB0D6623D67`, renew before
    `2027-11-10`).

  See [Renewing the signing certificates](#renewing-the-signing-certificates).
- **Release archives per platform:** `pyloros_<version>_<os>_<arch>` holds the CLI,
  `libpyloros_<version>_<os>_<arch>` holds the C library, `include/pyloros/pyloros.h`,
  and the notices, and on Linux `pyloros-pam_<version>_linux_<arch>.tar.gz` holds
  `lib/pyloros/pam_pyloros.so` and the notices. All twelve archives share one
  `checksums.txt`, so the Cosign signature and the provenance attestation cover each
  of them. The packaged header must match the frozen C ABI 1.0 SHA-256
  `3658113f89737a6a729fed95d00d111c83b8eeab5e18026baea500ad1dc61c4e`.
- **Library signatures:** `libpyloros.dylib` is signed with the Developer ID and
  notarized, and `pyloros.dll` carries a timestamped Certum Authenticode signature.
  Linux has no equivalent check at load time: verify `libpyloros.so` and
  `pam_pyloros.so` through `checksums.txt` and the attestation.
- **Loading the signed library on macOS:** a host process that enforces library
  validation refuses `libpyloros.dylib` unless it has the same Team ID or the
  `com.apple.security.cs.disable-library-validation` entitlement. Check the host with
  `codesign -d --entitlements - <executable>`.
- **Pin released digests:** signing changes the file. Pin the SHA-256 of files from a
  published release, never from the unsigned staging artifacts.
- **Zero-secret compilation & transit integrity:** `build-linux`,
  `build-linux-arm64`, `build-macos`, `build-windows`, and the pinned
  `Le-Syl21/ssign` builder run without signing credentials and pass SHA-256
  digests between jobs. Signing jobs verify every incoming binary and library digest
  before signing. `verify-macos` checks the signed macOS files before `sign-windows`
  runs.
- **OpenSSL for Windows from source:** `build-windows` builds a pinned OpenSSL LTS
  release instead of using the copy on the runner. `check-release` requires the newest
  patch release of that series, and `verify-windows-archive` checks the version in the
  signed files. See [Updating OpenSSL for Windows](#updating-openssl-for-windows).
- **Native verification on final archives:** `verify-linux-archive`,
  `verify-linux-arm64-archive`, `verify-macos-archive`, and
  `verify-windows-archive` independently check the packaged release bundle
  inventory, `checksums.txt`, embedded binary and library digests, dynamic link policy,
  loading of the C library and its ABI version,
  execution (`--help`, `--version`, and `emv challenge`), `codesign` + `spctl`
  (`source=Notarized Developer ID`), Windows SDK `signtool` +
  `Get-AuthenticodeSignature`, and Windows PE icon + `VS_VERSION_INFO` resources
  (`tests/verify_windows_resources.ps1`) before `publish` signs `checksums.txt`
  with pinned Cosign (`v3.1.4`) and attests build provenance.
- **`publish` has no environment:** it holds no signing secrets, uses only the
  workflow's OIDC identity for Cosign and the attestation, and runs only after
  the approved signing jobs and all verification jobs succeed. It verifies its
  own Cosign signature and attestations before handing over the bundle.
- **Draft-first publication:** no job pushes a git tag. `Upload the verified
  GitHub release draft` uploads all 14 verified assets to a draft GitHub release
  targeting the exact dispatched `master` commit SHA, checks every uploaded
  digest, and prints the verification and publish commands in the workflow
  summary.

Until a draft is published, the workflow artifacts (unsigned and signed
binaries, the verified bundle) can be downloaded by anyone who can see the
repository's Actions runs. They are kept for 1 day.

## Reproducible builds

Release builds apply compiler and linker determinism flags exclusively in the
`Release` configuration so debug coverage and static-analysis paths remain
unchanged:

- **GCC and Clang (Linux and macOS):** `-ffile-prefix-map` normalizes the source
  and build directories to `.` and `build`, Linux ELF outputs pin
  `--build-id=sha1` (with `pam_pyloros.so` linked with `-z,relro,-z,now,-z,nodelete`),
  and macOS builds normalize `N_OSO` debug-map prefixes with `-oso_prefix` and
  `ZERO_AR_DATE=1`.
- **MSVC (Windows):** `/Brepro`, `/experimental:deterministic`, and `/pathmap`
  normalize compiler outputs, and `/BREPRO` normalizes static archives and linked
  PE images before Authenticode timestamped signing. The OpenSSL build for Windows
  uses `/experimental:deterministic` and `/pathmap` too, because OpenSSL puts the
  names of its source files into error messages.
- **Archive packaging:** `.github/scripts/stage_prerelease.py` writes deterministic
  PAX tarballs (`mtime=1704067200`, `uid=0`, `gid=0`, gzip `mtime=0`) and ZIP
  archives (fixed timestamp and sorted member order), and `.github/workflows/prerelease-staging.yml`
  verifies that unsigned `Release` binaries built from distinct source and build
  directory paths match byte for byte and embed no build-host paths.

## Triggering a signed draft release

Trial the pipeline with a release candidate before the first final release.
`prerelease` defaults to `false`; a version with a hyphen is always marked as a
prerelease.

```sh
gh workflow run release.yml --ref master -f version=1.0.1-rc.1
```

Approve the `release` environment deployment when prompted (`sign-macos` and
`sign-windows`). When the run finishes, its summary shows the draft ID, the
dispatched commit, whether the draft is a prerelease (yes/no), a check block
(`git ls-remote` for the tag, the draft metadata, and a `diff` of the uploaded
asset digests against the verified bundle), and one explicit publish command.
Run the check block, confirm that `git ls-remote` prints nothing and `diff`
prints no differences, then run the publish command.

### Resuming an interrupted draft upload

If `Upload the verified GitHub release draft` fails after the draft was
created, rerun **only that job** in the same workflow run (`Re-run failed
jobs`) while the verified bundle artifact still exists (1 day). The job finds
the draft by tag, run, and bundle digest, uploads only missing assets, and
refuses to continue if an existing asset has a different digest; it never
overwrites one. A rerun of this job does not sign again. If the artifact has
expired, or the job reports a mismatch, delete the draft and dispatch a new
run.

## Renewing the signing certificates

Renew each signing certificate before its expiry to keep signing new releases.
Existing macOS Pyloros binaries signed and notarized with a secure timestamp
remain usable after the old Developer ID authority expires.
[Apple's guidance](https://developer.apple.com/news/?id=w4atic4c) covers these
binaries and the separate rules for installer packages.

### Apple Developer ID

The certificate in use expires on 1 February 2027, together with Apple's old
Developer ID authority. Certificates from the current authority (G2) are valid
for one year, so repeat these steps every year. You need a Mac and the Account
Holder role. Apple describes the replacement in its
[account help](https://developer.apple.com/help/account/certificates/replace-developer-id-certificates/).

1. Create a certificate signing request in Keychain Access. Add a **Developer ID
   Application** certificate in the
   [developer account](https://developer.apple.com/account/resources/certificates/list)
   and choose **G2 Sub-CA**. With another choice the new certificate can also
   expire on 1 February 2027.
2. Double-click the downloaded file to install it. In Keychain Access, open
   **My Certificates**, select only the new certificate and export it as
   `developer-id.p12`. The old certificate has the same name. If the file
   contains both, `codesign` stops because the name is ambiguous.
3. Check the file. The count must be 1. Confirm the expected Developer ID
   Application identity and Team ID, that the issuer's organizational unit is
   G2, and that the certificate expires about one year ahead. Use the bundled
   macOS `openssl`. When reading a PKCS#12 file with legacy encryption in
   OpenSSL 3, add `-legacy`.

   ```sh
   /usr/bin/openssl pkcs12 -in developer-id.p12 -clcerts -nokeys -out developer-id.pem
   grep -c 'BEGIN CERTIFICATE' developer-id.pem
   /usr/bin/openssl x509 -in developer-id.pem -noout -subject -issuer -enddate
   ```

4. Replace the two secrets in both repositories. Enter the PKCS#12 password
   when `gh secret set MACOS_SIGN_PASSWORD` prompts.
   [GitHub CLI manual](https://cli.github.com/manual/gh_secret_set)

   ```sh
   for repo in pyloros pyloros-java; do
     base64 -i developer-id.p12 | gh secret set MACOS_SIGN_P12 --env release --repo "mateusz-klatt/$repo"
     gh secret set MACOS_SIGN_PASSWORD --env release --repo "mateusz-klatt/$repo"
   done
   ```

   The `MACOS_NOTARY_*` secrets are a separate API key and stay as they are.
5. Change the expiry date in this document and in `.github/workflows/release.yml`
   of both repositories. The name and the Team ID stay the same.
6. Delete `developer-id.p12`, or keep it only where you keep other private keys.
   Do not revoke the old certificate: macOS then refuses to install software
   that was signed with it.

To check the new certificate early, run the core
[signed draft workflow](#triggering-a-signed-draft-release) with an unused
prerelease version whose base matches `CMakeLists.txt` on `master`. Keep the
release as a draft and remove it after verifying the results. Java imports its
own copy of the signing material, so check the Java macOS signing job separately
before publishing its next release.

### Certum

The certificate in use expires on 10 November 2027. A new certificate has a new
thumbprint. Before the first release signed with it, change the thumbprint in:

- `EXPECTED_WINDOWS_THUMBPRINT` in `.github/workflows/release.yml`, here and in
  `pyloros-java`
- `$PylorosSignerThumbprint` in `scripts/tray_signature.ps1` in `pyloros-dotnet`
- this document. Keep the old thumbprint for the releases that it signed.

The Java release also checks the signer chain against pinned Certum
intermediates. If the certificate renewal changes the chain, update those pins
and re-run the chain verification before publishing.

Release the core archives signed with the new certificate first. Then update
the Java core archive pins and the Tray's `core_version` input for the releases
that use the new thumbprint. Both workflows check the signer of the core
binaries they redistribute.

For `CERTUM_EMAIL` and `CERTUM_OTP`, update the protected signing environments
in all three repositories if the configured account or its credentials change.

## Updating OpenSSL for Windows

The Windows files contain a static copy of OpenSSL that
[`.github/scripts/windows_openssl.py`](../.github/scripts/windows_openssl.py) builds
from source. A release stops if OpenSSL has a newer patch release of the same series,
or if the script cannot read the list of OpenSSL releases. To update the copy:

1. Download `openssl-<version>.tar.gz` and its `.asc` signature from the
   [OpenSSL releases](https://github.com/openssl/openssl/releases).
2. Import [`pubkeys.asc`](https://openssl-library.org/source/pubkeys.asc) and check the
   signature. The primary key must have the fingerprint shown on the
   [OpenSSL download page](https://openssl-library.org/source/).

   ```sh
   version=3.5.10 # Use the new version.
   gpg --import pubkeys.asc
   gpg --verify "openssl-${version}.tar.gz.asc" "openssl-${version}.tar.gz"
   sha256sum "openssl-${version}.tar.gz"
   ```

3. Change `OPENSSL_VERSION`, `OPENSSL_DATE` (the release date) and `OPENSSL_SHA256`
   in the script.
4. Open a pull request. The staging workflow builds this OpenSSL, runs all tests with
   it and checks the Windows files. The reviewer repeats step 2 and compares the
   SHA-256.

Support for OpenSSL 3.5 ends on 8 April 2030. Move to a newer LTS series before that
day. This also changes `OPENSSL_SUPPORT_END` and the series in
`test_windows_openssl.py`.

## Verifying downloaded release assets

1. **Verify `checksums.txt` Sigstore signature (Cosign v3.1.4 or newer):**

   ```sh
   cosign verify-blob \
     --bundle checksums.txt.sigstore.json \
     --certificate-identity-regexp '^https://github\.com/mateusz-klatt/pyloros/\.github/workflows/release\.yml@refs/heads/master$' \
     --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
     checksums.txt
   ```

2. **Verify archive SHA-256 digests and GitHub build provenance:**

   ```sh
   sha256sum --check --strict --ignore-missing checksums.txt
   gh attestation verify pyloros_<version>_linux_amd64.tar.gz --repo mateusz-klatt/pyloros \
     --signer-workflow mateusz-klatt/pyloros/.github/workflows/release.yml \
     --source-ref refs/heads/master
   gh attestation verify pyloros-pam_<version>_linux_amd64.tar.gz --repo mateusz-klatt/pyloros \
     --signer-workflow mateusz-klatt/pyloros/.github/workflows/release.yml \
     --source-ref refs/heads/master
   ```

3. **Verify native platform signatures after extracting:**
   - **macOS (`darwin_arm64`, `darwin_amd64`):**
     ```sh
     # Use libpyloros.dylib instead of pylorosctl for the library archive.
     codesign --verify --strict --verbose=2 pylorosctl
     codesign -dv pylorosctl 2>&1 | grep -Fx 'TeamIdentifier=26MP7QQP95'
     spctl -a -vvv -t install pylorosctl
     ```
   - **Windows (`windows_amd64`):**
     ```powershell
     # Use .\pyloros.dll for the library archive.
     $sig = Get-AuthenticodeSignature .\pylorosctl.exe
     $sig.Status                       # Valid
     $sig.SignerCertificate.Thumbprint # 9C837C68415187A72D88612BDF14FCB0D6623D67
     ```
