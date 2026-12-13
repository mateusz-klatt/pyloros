# Verifiable 0.2.0 prerelease staging

Pyloros tracks its first verifiable prerelease in
[#15](https://github.com/mateusz-klatt/pyloros/issues/15) using the CMake
project version (`0.2.0` in `CMakeLists.txt`). Before adding a tag-triggered
publishing workflow, this document records the archive layout, the Linux PAM
packaging decision, the per-platform linking policy, and the repository gates
that must be configured first.

## Archive scope and PAM decision

The portable prerelease archives distribute only the `pylorosctl` CLI and
license notices:

- `pyloros_<version>_linux_amd64.tar.gz`
- `pyloros_<version>_windows_amd64.zip`
- `pyloros_<version>_darwin_arm64.tar.gz`

Each archive contains one top-level directory matching the archive stem with
four files:

- `pylorosctl` (or `pylorosctl.exe` on Windows)
- `LICENSE`
- `NOTICE`
- `THIRD_PARTY_NOTICES.md`

**Experimental Linux PAM module (`pam_pyloros.so`)**: distribute separately
from the CLI archives (and omit from the initial CLI-only `0.2.0` draft
prerelease). `pam_pyloros.so` is marked experimental, depends on the host
distribution's `libpam` and `glibc`, and requires root installation under
`/usr/local/lib/pyloros` with `/etc/security/pyloros` (`0700`, `root:root`)
and explicit PAM stack configuration; see
[the PAM binding-store access model](pam-binding-access.md).

## Platform linking and verification policy

Unsigned CI staging runs `.github/workflows/prerelease-staging.yml` with
`permissions: contents: read` and no signing credentials. Each platform builds
in Release mode, packages the archive with `.github/scripts/stage_prerelease.py`,
records SHA-256 digests in `checksums.txt`, extracts the archive into an
isolated temporary directory, inspects shared-library links, and executes the
extracted binary (`--help` and `emv challenge`):

- **macOS (`darwin_arm64`)**: configure with `-DOPENSSL_USE_STATIC_LIBS=ON` so
  `pylorosctl` links only Apple system libraries (`PCSC.framework`,
  `libc++.1.dylib`, `libSystem.B.dylib`) with no Homebrew dylib dependency.
  Verification fails if `otool -L` reports any library outside
  `/System/Library/` or `/usr/lib/`.
- **Windows (`windows_amd64`)**: configure Visual Studio 2022 (`x64`, Release)
  with static OpenSSL and static MSVC runtime (`-DOPENSSL_USE_STATIC_LIBS=ON`,
  `-DOPENSSL_MSVC_STATIC_RT=ON`, `-DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded`).
  Verification parses the PE32+ import table to reject dynamic OpenSSL or
  VC++/UCRT runtime DLL imports (`libcrypto*`, `vcruntime*`, `msvcp*`,
  `ucrtbase*`) and executes the extracted binary with a sanitized `PATH`
  limited to Windows system directories.
- **Linux (`linux_amd64`)**: configure with `-DPYLOROS_BUILD_PAM=OFF` and
  `-DOPENSSL_USE_STATIC_LIBS=ON` for the CLI archive. `libpcsclite.so.1`
  remains dynamically linked to match the host `pcscd` daemon; `ldd`
  verification rejects dynamic `libcrypto`/`libssl` dependencies as well as
  unresolved or non-system library paths.

## Prerequisites before adding the publishing workflow

Follow the release architecture used in
[Proxenos v1.3.0](https://github.com/mateusz-klatt/proxenos/releases/tag/v1.3.0)
and [Iris v0.15.0](https://github.com/mateusz-klatt/iris/releases/tag/v0.15.0):
isolated unsigned builds without credentials, digest-verified handoff to
dedicated signing jobs, verification of extracted signed archives on native
runners, keyless Cosign signature on `checksums.txt`, and
`actions/attest-build-provenance` creating a draft prerelease.

Before adding a `v*` tag publishing workflow to `mateusz-klatt/pyloros`, the
repository owner must complete these governance and credential gates:

1. **Tag protection rulesets**: add active GitHub tag rulesets for
   `refs/tags/v*` restricting tag creation to repository administrators and
   blocking tag updates and deletions with zero bypass actors.
2. **Release environment and signing secrets**: create a protected `release`
   GitHub Environment and provision Apple Developer ID + notarization secrets
   (`MACOS_SIGN_P12`, `MACOS_SIGN_PASSWORD`, `MACOS_NOTARY_ISSUER_ID`,
   `MACOS_NOTARY_KEY_ID`, `MACOS_NOTARY_KEY`) and Windows Authenticode secrets
   (`CERTUM_EMAIL`, `CERTUM_OTP`, plus the pinned signer certificate
   thumbprint).
3. **Architecture matrix confirmation**: confirm whether `0.2.0` ships the
   three CI-verified targets above or also adds `darwin_amd64`, `linux_arm64`,
   and `windows_arm64`.
