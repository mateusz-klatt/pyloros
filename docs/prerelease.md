# Unsigned prerelease staging

Pull requests that change sources, build files, or release scripts run
`.github/workflows/prerelease-staging.yml` (it can also be started by hand),
which builds the same CLI archives
as the signed release pipeline ([`release.md`](release.md)) without any
signing credentials. This document records the archive layout, the Linux PAM
packaging decision, and the per-platform linking policy that both workflows
check.

## Archive scope and PAM decision

The portable archives distribute only the `pylorosctl` CLI and license
notices:

- `pyloros_<version>_linux_amd64.tar.gz`
- `pyloros_<version>_linux_arm64.tar.gz`
- `pyloros_<version>_windows_amd64.zip`
- `pyloros_<version>_darwin_arm64.tar.gz`
- `pyloros_<version>_darwin_amd64.tar.gz`

Each archive contains one top-level directory matching the archive stem with
four files:

- `pylorosctl` (or `pylorosctl.exe` on Windows)
- `LICENSE`
- `NOTICE`
- `THIRD_PARTY_NOTICES.md`

**Linux PAM module (`pam_pyloros.so`)**: not in the CLI archives. Since 1.3.0 it
has its own archives, `pyloros-pam_<version>_linux_<arch>.tar.gz`; see
[Official signed releases](../README.md#official-signed-releases). It depends on
the host distribution's `libpam` and `glibc`, and requires root installation
under `/usr/local/lib/pyloros` with `/etc/security/pyloros` (`0700`,
`root:root`) and explicit PAM stack configuration. On hosts that the archives do
not support, build and install it from source with `sudo cmake --install build`.
See [the PAM binding-store access model](pam-binding-access.md).

## Platform linking and verification policy

Unsigned CI staging runs `.github/workflows/prerelease-staging.yml` with
`permissions: contents: read` and no signing credentials. Each platform builds
in Release mode, packages the archive with `.github/scripts/stage_prerelease.py`,
records SHA-256 digests in `checksums.txt`, extracts the archive into an
isolated temporary directory, inspects shared-library links, and executes the
extracted binary (`--help` and `emv challenge`):

- **macOS (`darwin_arm64`, `darwin_amd64`)**: configure with `-DOPENSSL_USE_STATIC_LIBS=ON` so
  `pylorosctl` links only Apple system libraries (`PCSC.framework`,
  `libc++.1.dylib`, `libSystem.B.dylib`) with no Homebrew dylib dependency.
  Verification fails if `otool -L` reports any library outside
  `/System/Library/` or `/usr/lib/`.
- **Windows (`windows_amd64`)**: build the pinned OpenSSL with
  `.github/scripts/windows_openssl.py`, run all tests with it, and configure Visual
  Studio 2022 (`x64`, Release) with static OpenSSL and static MSVC runtime
  (`-DOPENSSL_USE_STATIC_LIBS=ON`, `-DOPENSSL_MSVC_STATIC_RT=ON`,
  `-DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded`).
  Verification parses the PE32+ import table to reject dynamic OpenSSL or
  VC++/UCRT runtime DLL imports (`libcrypto*`, `vcruntime*`, `msvcp*`,
  `ucrtbase*`) and executes the extracted binary with a sanitized `PATH`
  limited to Windows system directories.
- **Linux (`linux_amd64`, `linux_arm64`)**: configure with `-DPYLOROS_BUILD_PAM=OFF` and
  `-DOPENSSL_USE_STATIC_LIBS=ON` for the CLI archive. `libpcsclite.so.1`
  remains dynamically linked to match the host `pcscd` daemon; `ldd`
  verification rejects dynamic `libcrypto`/`libssl` dependencies as well as
  unresolved or non-system library paths.

## Repository gates

The signed release pipeline relies on these repository settings, all in place:

1. **Tag protection rulesets** for `refs/tags/v*`: only repository
   administrators can create tags, and nobody can update or delete them.
2. **Protected `release` environment** holding the Apple Developer ID and
   notarization secrets and the Windows Certum Authenticode secrets, limited to
   `master` and requiring the owner's approval.
3. **Architecture matrix**: `linux_amd64`, `linux_arm64`, `darwin_arm64`,
   `darwin_amd64`, and `windows_amd64`.
