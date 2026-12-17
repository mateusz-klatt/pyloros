# Pyloros Windows C ABI (`pyloros.dll`)

This document describes Windows-specific behavior and build guarantees for the
Pyloros C ABI 1.0 shared library (`pyloros.dll`, header `include/pyloros/pyloros.h`).

## Shared Library and Exports

- **Artifact name:** `pyloros.dll` (exact 10 `pyloros_*` ABI 1.0 exports defined in
  `src/libpyloros.def`, zero C++/OpenSSL exports, zero test hooks).
- **No PC/SC or PAM dependencies:** `pyloros.dll` implements only the remote
  mTLS 1.3 client path and must never import `winscard.dll`, PC/SC, or PAM.
- **System32 import pinning:** MSVC and `clang-cl` release builds linking both
  static OpenSSL and static MSVC CRT (`-DOPENSSL_USE_STATIC_LIBS=ON
  -DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded`) link `pyloros.dll` with
  `/DEPENDENTLOADFLAG:0x800` (`LOAD_LIBRARY_SEARCH_SYSTEM32`), so Windows
  resolves the DLL's system imports (`ws2_32.dll`, `crypt32.dll`,
  `advapi32.dll`, `kernel32.dll`, etc.) strictly from `System32` regardless of
  how the host process loaded `pyloros.dll`. Dynamic-OpenSSL builds
  (`OPENSSL_USE_STATIC_LIBS=OFF`), dynamic-CRT (`/MD`) builds (where app-local
  MSVC runtime DLLs may live alongside the host executable), and GNU MinGW `ld`
  / MinGW-mode `lld` (which do not emit Load Config `DependentLoadFlags`) omit
  this flag explicitly.
- **Release linkage:** Release artifacts built for SDK distribution must link
  statically against OpenSSL and the MSVC CRT (`-DOPENSSL_USE_STATIC_LIBS=ON
  -DOPENSSL_MSVC_STATIC_RT=ON -DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded`) so
  `pyloros.dll` imports only Windows system DLLs and carries
  `DependentLoadFlags = 0x0800` (verified via
  `tests/c_api_exports_windows.cmake` with `-DSYSTEM_DLLS_ONLY=ON
  -DREQUIRE_DEPENDENT_LOAD_FLAG=ON`).

## Configuration Path Rules on Windows

- **ABI argument (`config_path_utf8` in `pyloros_client_open_remote`):**
  - Must be valid UTF-8 with no embedded NUL bytes (`1..4096` bytes).
  - Decoded explicitly to UTF-16 via `MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS)`
    — never through the process ANSI code page (`ACP`). Invalid UTF-8 returns
    `PYLOROS_E_ARGUMENT`.
  - Must be **drive-absolute** (`[A-Za-z]:\` or `[A-Za-z]:/`), enforced through
    the shared `remote_config::detail::is_windows_drive_absolute_path` helper.
    Relative paths, drive-relative paths (`C:remote.conf`, `\remote.conf`),
    POSIX-style root paths (`/etc/remote.conf`), UNC paths (`\\server\share\...`,
    `//server/...`), and Win32 device / non-normalized prefixes (`\\?\`, `\\.\`,
    `\??\`) are rejected with `PYLOROS_E_ARGUMENT`. Rejecting UNC and device
    prefixes avoids implicit trust of remote SMB hosts, Windows credential
    leakage, and Win32 path-normalization bypasses.
- **Paths inside `remote.conf` (`ca_cert`, `client_cert`, `client_key`):**
  - Enforced by the same drive-absolute / no-UNC / no-device rule.
  - Configuration file contents are **ASCII-only** on every platform (printable
    ASCII `0x20..0x7E` plus tab). While `config_path_utf8` itself may include
    non-ASCII UTF-8 characters on Windows, paths written inside `remote.conf`
    must be ASCII. Keep configuration and credentials under
    `%ProgramData%\Pyloros` rather than a user profile whose name contains
    non-ASCII characters.

## Module Lifetime, Cancel Wakeup, and OpenSSL Shutdown

- **Self-pinning (Q8):** In `pyloros_client_open_remote` (before reading or
  cleansing TLS credentials) and before spawning the first worker thread,
  `pyloros.dll` pins its own image for process lifetime via
  `GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN, ...)`.
  A caller calling `FreeLibrary` while an attempt worker is still active will not
  unmap code executing on that worker thread.
- **Cancel wakeup socketpair:** Cancellation wakes blocking `WSAPoll` I/O through
  a per-attempt loopback TCP pair (`127.0.0.1:0`, `WSA_FLAG_NO_HANDLE_INHERIT`,
  `SO_EXCLUSIVEADDRUSE`, non-blocking writer `connect` bounded by `WSAPoll` +
  `SO_ERROR`, non-blocking listener bounded by `WSAPoll` before `accept`,
  loopback IP + writer port verification, and explicit
  `SetHandleInformation(reader, HANDLE_FLAG_INHERIT, 0)` so child processes
  cannot inherit the socket handle).
- **Private OpenSSL lifetime (`OPENSSL_INIT_NO_LOAD_CONFIG | OPENSSL_INIT_NO_ATEXIT`):**
  Static-OpenSSL builds (`-DOPENSSL_USE_STATIC_LIBS=ON`, defining
  `PYLOROS_PRIVATE_OPENSSL`) initialize the private embedded OpenSSL copy once in
  `pyloros_client_open_remote` with `OPENSSL_INIT_NO_LOAD_CONFIG |
  OPENSSL_INIT_NO_ATEXIT` before reading or cleansing TLS credentials, never call
  `OPENSSL_cleanup()`, and release private OpenSSL thread-local state via
  `OPENSSL_thread_stop()` after the last operation on each worker and on return
  from outermost C ABI calls that used the private runtime. Shared-OpenSSL
  development builds preserve the host's OpenSSL initialization policy.
