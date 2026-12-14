# Verifiable signed releases

Pyloros publishes signed CLI archives (`pylorosctl` / `pylorosctl.exe`) for
`linux_amd64`, `linux_arm64`, `darwin_arm64`, and `windows_amd64` together with
`LICENSE`, `NOTICE`, `THIRD_PARTY_NOTICES.md`, a Cosign-signed SHA-256 manifest
(`checksums.txt` + `checksums.txt.sigstore.json`), and GitHub build provenance
attestations.

The experimental Linux PAM module (`pam_pyloros.so`) is intentionally excluded
from generic CLI release archives because PAM modules couple to the host
distribution's `libpam0g` ABI and root-owned `/etc/pam.d/` configuration; build
and install `pam_pyloros.so` from source or distribution-specific packages
instead.

## Supply-chain security model

The signing workflow ([`.github/workflows/release.yml`](../.github/workflows/release.yml))
follows the same isolated draft-release model used by Proxenos and Iris:

- **No tag-push trigger:** Real signed releases start only via
  `workflow_dispatch` on protected `master` with an explicit SemVer `version`
  input whose base `X.Y.Z` matches `CMakeLists.txt`.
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
- **Zero-secret compilation & transit integrity:** `build-linux`,
  `build-linux-arm64`, `build-macos`, `build-windows`, and the pinned
  `Le-Syl21/ssign` builder run without signing credentials and pass SHA-256
  digests between jobs. Signing jobs verify every incoming binary digest before
  signing. `verify-macos` checks the signed macOS binary before `sign-windows`
  runs.
- **Native verification on final archives:** `verify-linux-archive`,
  `verify-linux-arm64-archive`, `verify-macos-archive`, and
  `verify-windows-archive` independently check the packaged release bundle
  inventory, `checksums.txt`, embedded binary digests, dynamic link policy,
  execution (`--help`, `--version`, and `emv challenge`), `codesign` + `spctl`
  (`source=Notarized Developer ID`), Windows SDK `signtool` +
  `Get-AuthenticodeSignature`, and Windows PE icon + `VS_VERSION_INFO` resources
  (`tests/verify_windows_resources.ps1`) before `publish` signs `checksums.txt`
  with pinned Cosign (`v3.1.4`) and attests build provenance.
- **Draft-first publication:** `publish` never pushes a git tag; it uploads all
  6 verified assets to a draft GitHub release targeting the exact dispatched
  `master` commit SHA and prints exact `gh api` verification and publish
  commands in the workflow summary.

## Triggering a signed draft prerelease

```sh
gh workflow run release.yml --ref master -f version=0.2.0-rc.1 -f prerelease=true
```

Approve the `release` environment deployment when prompted (`sign-macos` and
`sign-windows`), then review the workflow summary and run its printed `gh api`
check and publish commands.

## Verifying downloaded release assets

1. **Verify `checksums.txt` Sigstore signature (Cosign):**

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
   gh attestation verify pyloros_0.2.0-rc.1_linux_amd64.tar.gz --repo mateusz-klatt/pyloros
   ```

3. **Verify native platform signatures after extracting:**
   - **macOS (`darwin_arm64`):**
     ```sh
     codesign --verify --strict --verbose=2 pylorosctl
     spctl -a -vvv -t install pylorosctl
     ```
   - **Windows (`windows_amd64`):**
     ```powershell
     Get-AuthenticodeSignature .\pylorosctl.exe | Format-List Status, SignerCertificate, TimeStamperCertificate
     ```
