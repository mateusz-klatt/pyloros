# Verifiable signed releases

Pyloros publishes signed CLI archives (`pylorosctl` / `pylorosctl.exe`) for
`linux_amd64`, `linux_arm64`, `darwin_arm64`, `darwin_amd64`, and `windows_amd64` together with
`LICENSE`, `NOTICE`, `THIRD_PARTY_NOTICES.md`, a Cosign-signed SHA-256 manifest
(`checksums.txt` + `checksums.txt.sigstore.json`), and GitHub build provenance
attestations.

The Linux PAM module (`pam_pyloros.so`) is intentionally excluded from the CLI
release archives because PAM modules couple to the host distribution's
`libpam0g` ABI and root-owned `/etc/pam.d/` configuration. Build and install it
from source with `sudo cmake --install build` (see the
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
- **Two archives per platform:** `pyloros_<version>_<os>_<arch>` holds the CLI and
  `libpyloros_<version>_<os>_<arch>` holds the C library, `include/pyloros/pyloros.h`
  and the notices. All ten archives share one `checksums.txt`, so the Cosign
  signature and the provenance attestation cover each of them. The packaged header
  must match the frozen C ABI 1.0 SHA-256
  `3658113f89737a6a729fed95d00d111c83b8eeab5e18026baea500ad1dc61c4e`.
- **Library signatures:** `libpyloros.dylib` is signed with the Developer ID and
  notarized, and `pyloros.dll` carries a timestamped Certum Authenticode signature.
  Linux has no equivalent check at load time: verify `libpyloros.so` through
  `checksums.txt` and the attestation.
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
  GitHub release draft` uploads all 12 verified assets to a draft GitHub release
  targeting the exact dispatched `master` commit SHA, checks every uploaded
  digest, and prints the verification and publish commands in the workflow
  summary.

Until a draft is published, the workflow artifacts (unsigned and signed
binaries, the verified bundle) can be downloaded by anyone who can see the
repository's Actions runs. They are kept for 1 day.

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
