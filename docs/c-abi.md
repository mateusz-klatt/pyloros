# Remote client C ABI 1.0

The [public header](../include/pyloros/pyloros.h) defines the client interface
available since Pyloros 1.1.0. The [fixtures](../tests/abi/README.md)
exercise a reference model. Use the runtime tests to verify the compiled
library and its exchange with the reader proxy.

## Scope and trust boundary

A service connects to an approved reader proxy over mutual TLS. The C++ client
creates a fresh challenge and verifies the returned proof locally against
a snapshot of one account's trusted keys. The service owns the user session,
the binding registry, first-factor policy and authorization. The proxy has
no account registry. See [remote reader](remote-reader.md) and
[security limits](../SECURITY.md#known-limitations).

* Obtain the account from the authenticated session. Read the corresponding
  keys from an application-controlled registry. A configuration file defines
  transport identity and routing. It contains no account bindings.
* Use a separate client certificate per application with its own proxy entry.
  Keep root-owned PAM credentials separate. The library reads the private
  key from a protected file, constructs the TLS context, and clears temporary
  PEM buffers. The TLS provider retains its own key material. Rotation uses
  a newly opened client, followed by draining the old one.
* The reader host must be trusted. The service must be able to reach it, for
  instance on a managed LAN or VPN. The first SDKs have no direct PC/SC, PAM
  or PKI API, raw proof API, caller-selected challenge or UID fallback.
* `VERIFIED` means the possession factor verified for this attempt. Only the
  service may authorize a business operation. Bind each attempt to a single
  account, session, immutable operation and revision. Before commit check the
  current session, authorization, key enrollment and revocation. Consume the
  operation atomically at most once. Reading a terminal result twice gives no
  second grant. The token does not sign the account, action or business data.
* Keep account identifiers, comparison codes, public and private keys, card
  data, proofs, challenges and certificates out of logs, telemetry, examples
  and test captures. Return stable categories across the ABI. Never expose
  exception strings from the provider, OS or C++ runtime.

### Profiles

| Mask bit | Profile | Application policy |
| --- | --- | --- |
| 1 | `piv-p256` | Default in both SDKs |
| 2 | `emv-mastercard-cda` including Walletmor | Explicit opt-in |
| 4 | `emv-visa-fdda` | Explicit opt-in |

For either EMV profile, require the account password **before starting** the
attempt and a persistent failed-attempt lockout per account, shared across
instances. The application must enforce both. No flag purports to check the
password. Recreating a client cannot clear the account's limit. EMV binds
only four bytes of the challenge. Short deadlines cannot eliminate replay.
The existing [profile tradeoffs](../SECURITY.md#token-profile-security-tradeoffs)
apply. CI uses synthetic fixtures only.

## Call sequence

1. Load a matching 64-bit artifact. Call `pyloros_abi_version` first. The
   high 16 bits are the major and the low 16 bits the minor. Version 1.0
   returns `0x00010000` independently of the product and package versions.
   Require a matching major and a minor at least as recent as the one needed
   by the binding. Resolve optional functions only after that check.
2. Open one client at service initialization. This may block on local file I/O.
   Require an absolute UTF-8 config path of 1–4096 bytes
   (`E_ARGUMENT` for relative or oversized input),
   and absolute paths for all TLS files (`E_CONFIG` for a bad setting).
   Convert paths explicitly to UTF-16 on Windows. Use trusted parent
   directories. For the config, CA certificate, client certificate and key
   validate type, ownership and permissions on the same handle used for
   reading. Reject links, reparse points and writes by untrusted identities.
   Additionally reject private keys readable by unrelated principals. Check
   Windows ACLs before reading.
3. Build `pyloros_start_v1`. Supply a UTF-8 account reference of
   1–256 bytes, 1–16 distinct trusted keys in registry order, and a nonzero mask of known profiles.
   Each key has exactly one supported profile and a single public PEM of at
   most 16384 bytes that parses for that profile. Reject invalid or duplicate
   keys, even in filtered entries. Intersect the mask with enrolled profiles
   locally. An empty intersection gives `E_POLICY` before any network access.
   Preserve the original index of each eligible key. The account field is a
   local, opaque reference for the native pending attempt's target and its
   key snapshot. Prefer a per-session pseudonym. The native library performs
   no account lookup and must never transmit or log it. Client, account, key
   list and operation must remain associated in managed code until completion.
4. Start copies inputs before returning. For every failed create or start with
   a writable output, set the handle to zero. Network operations run in the
   background. The worker performs the existing synchronous exchange with
   a cancellation-aware transport and typed errors. It creates a new TLS 1.3
   session per attempt. It never calls into the JVM or CLR.
5. Poll without blocking. `PENDING` means no action is required. At `PROMPT`,
   get the server DNS name, comparison code, remaining time and opaque
   `prompt_id`. Repeated reads return the same ID with decreasing time left.
   Use the configured DNS identity verified in the TLS handshake and the
   locally derived TLS session comparison code. Never display proxy-provided
   strings in these fields. Require an ASCII DNS name containing only letters,
   digits, dots and hyphens, and exactly eight uppercase Crockford Base32
   characters in two groups of four separated by a hyphen. Check lengths
   against buffer capacities. Invalid prompt fields give `PROTOCOL_ERROR`
   without display. Show the prompt in the interactive UI. Acknowledge that
   exact ID only after the handler has reported successful display. Never acknowledge
   on queueing alone. On handler failure cancel and return a display error.
6. On terminal state take one copy of the result, stop polling and release the
   attempt. The native result is immutable until release. Do not retry a
   failed attempt automatically. A new attempt requires a new challenge.

### Binary and ownership rules

Use the default target alignment and the declaration's calling convention.
Never pass C++ types, exceptions, native `bool`, platform `long`, unbounded
strings or allocator ownership across this boundary. All v1 structures have
fixed layouts. Zero reserved fields, initialize size fields to the exact
`sizeof` and clear caller-owned output buffers before each call. Use new
types and entry points for layout changes. A minor version must not set
new result bits without caller opt-in. Otherwise introduce a new structure.
All byte lengths exclude terminators. Reject embedded NUL in textual inputs and malformed UTF-8.
Validate every count and length before dereferencing or narrowing. Callers
are responsible for supplying readable and writable storage for the declared
extents until each call returns.

Handle values are positive process-local integers with type and generation
checks. A lookup acquires an internal reference before releasing the table lock.
Reject zero, all-bits-set, wrong-type and stale values. Never reuse a generation
after wraparound. Free native memory on the allocating side.

`PYLOROS_OK` (0) means the call succeeded. For poll, only a known state
`PYLOROS_VERIFIED` (100), a valid original key index, an allowed profile
matching that key and known flags can establish the factor. Fail closed on
zero state, unknown states, malformed lengths or unexpected fields. For all
other states the index is `PYLOROS_NO_KEY` and the profile is zero.

### Calls on the same handle

Calls may overlap on any thread. Give each call its own output storage.
Each observation or state change takes effect at a single point between
entry and return. A snapshot can already be stale when the caller uses it.
Only one component of the binding should deliver prompts for each attempt.

| Concurrent calls | Observable results |
| --- | --- |
| Two polls | Each sees a complete snapshot. Once terminal, all subsequent successful polls agree. |
| Poll and cancel | A poll before a winning cancel can see the previous state. Subsequent polls see `CANCELLED`. If completion wins, cancel returns `E_RESOLVED`. |
| Get prompt and ACK | A read before the ACK can still return the prompt. After a successful ACK, the prompt is consumed. See [prompt states](#prompt-and-terminal-states). |
| Two valid ACKs after a read | At most one succeeds. The other sees `E_NO_PROMPT` while pending or `E_RESOLVED` once terminal. |
| Start and client close | A start admitted before close participates in draining. Close blocks later starts with `E_CLOSED`. |
| Two releases of one live handle | One returns `OK`, the other `E_HANDLE`. |
| Release and another call | Lookups after invalidation return `E_HANDLE`. A call that already holds an internal reference can finish on the original object, even if its slot has since been reused. |

Keep the managed owner alive until the call returns. A cleanup path and
explicit disposal must share one release operation. Discard stale UI work
after cancellation or disposal, even if a concurrent read returned a prompt.

### Deadline, cancellation and shutdown

Use one monotonic budget from start, including resolution, connect, handshake,
exchange, display and verification. A zero requested timeout uses the config
value. Otherwise allow 100–60000 ms and take the smaller of the two. The
reservation can further shorten the remaining budget. A numeric address skips
resolution, with the configured server DNS identity still checked. Resolve
hostnames separately per attempt. Poll observes expiry even if a resolver
has stalled. A late resolver must never start a connection.

At or beyond the deadline, an unresolved attempt becomes `PROMPT_NOT_SHOWN`
if waiting for a display ACK or `TIMEOUT` otherwise. Check expiry before
committing any result. Serialize cancellation, timeout and completion at one
terminal transition. A cancel that wins publishes `CANCELLED` and wakes socket
I/O. A late cancel returns `E_RESOLVED`. Use one worker thread per attempt
with a hard admission limit. Count every worker until actual exit, including
cancelled jobs blocked in DNS. Reject excess starts with `E_CAPACITY`. Pin the
library before starting workers so that unloaded code cannot run.

Do not let child processes inherit the sockets of an attempt. A child that
holds the connection keeps it open after a cancel, and the reader stays busy.
macOS can only set this after it has created the socket. A process that the
application starts in that moment can still inherit it.

* `attempt_release` invalidates the handle and cancels outstanding work.
  It never joins. A later call with the same handle returns `E_HANDLE`.
* `client_close` rejects new starts with `E_CLOSED` and waits at most
  `max_wait_ms` for existing work. Zero tests immediately. Return
  `E_DRAIN_TIMEOUT` if work remains. The client stays closed to new work.
  Retrying close is safe.
* `client_release` invalidates only the client handle, without waiting.
  Existing attempts retain their own references and can complete independently.
  Managed finalizers may release. Explicit shutdown can also close with a
  finite budget. No code holds an internal lock across network or UI work.

## Protocol 3 and migration

The 1.0.x request parser validates the body **before** checking the version.
Keep the existing request path and 32-byte body. Send `X-Pyloros-Protocol: 3`
and exactly one `X-Pyloros-Token-Kinds` header on every SDK request, even
when requesting all profiles. Use a comma-separated list of the canonical
profile names above, in bit order, without duplicates or empty entries.
Reject absent, repeated, malformed or unknown entries before reservation.
The proxy intersects the request with its own configured list before using
any token. Empty intersections and excluded kinds produce `PROFILE_DENIED`.
A legacy v2 request never widens the proxy's policy. Do not send the account
or enrolled keys to the proxy.

| Client | Proxy 1.0.x | Proxy 1.1 |
| --- | --- | --- |
| Existing v2 client | Existing exchange | v2 under the proxy's policy |
| SDK v3 client | 426 before reservation, no retry | v3 with the profile intersection |

Test against a pinned 1.0.0 proxy with a synthetic reader. The client must
never downgrade to v2. Require the v3 response version on a successful
exchange. Malformed requests may produce 400. Do not infer a version error
from an arbitrary 400. Use HTTP 422 with an explicit
`X-Pyloros-Protocol: 3` for a profile denial. Before 102 this signals an
empty intersection, with no reservation or token interaction. After 102
it ends the attempt without a state-changing operation on the excluded
token. Without confirmed v3, 422 maps to `REMOTE_ERROR`. Leave v2 unchanged.

### Prompt and terminal states

Require exactly one well-formed HTTP 102 reservation before any success.
Only then expose the DNS name, session comparison code and time remaining.
Reading the prompt never acknowledges it. Scope every nonzero prompt ID to
one attempt. While unresolved, reject an ACK before the first read with
`E_NO_PROMPT` and a different ID after reading with `E_PROMPT_ID`.
A successful ACK consumes the prompt once. The next poll sees `PENDING`
or a terminal state if completion has already occurred. A binding must not
wait for an intermediate `PENDING` observation. Further reads and ACKs
return `E_NO_PROMPT` while pending and `E_RESOLVED` once terminal.
A display ACK is a local statement from the application. It cannot prove
that a person read, compared or accepted the codes.

After 102, at most one complete early response may be retained privately
within the protocol size limit. Even when 102 and 200 arrive in one read,
do not verify the proof or report success before a valid ACK. Clear the
buffer on cancellation, expiration, release or handler failure. A negative
terminal response can end a pending prompt immediately.

On a verified proof set the `PYLOROS_RESULT_RESPONSE_BEFORE_ACK` flag
if the complete 200 arrived in the client state machine before ACK. Other
states have zero flags. This describes local processing order only.
Both managed SDKs deny by default with a distinct `EARLY_RESPONSE` outcome
when the flag is set. Only an explicit application opt-in may return a
flagged verified result. An absent, wrong or expired ACK can never be
overridden. Warn operators to compare both codes before presenting a token.

| Condition | State |
| --- | --- |
| 403 before / after 102 | `HOST_DENIED` / `REJECTED` (includes proxy display failure) |
| 422 with / without confirmed v3 | `PROFILE_DENIED` / `REMOTE_ERROR` |
| 409 / 426 | `BUSY` / `PROTOCOL_MISMATCH` |
| 502 / 503 / 504 | `SIGNING_FAILED` / `UNAVAILABLE` / `TIMEOUT` |
| Other well-formed remote failure | `REMOTE_ERROR` |
| Connection or resolver failure / TLS failure | `UNREACHABLE` / `TLS_ERROR` |
| Bad framing, duplicate 102, 200 without 102 | `PROTOCOL_ERROR` |
| Valid format, no matching key / disallowed profile | `NOT_VERIFIED` / `PROFILE_DENIED` |
| Worker invariant failure | `INTERNAL_ERROR` |

## Integration and distribution

The core, `pyloros-java` and `pyloros-dotnet` are independently versioned
Apache-2.0 projects. Both SDKs must use the same header and test cases.
Start managed integration with a test double once the contract stabilizes.
Run final compatibility tests on **actual** packages and core binaries.

### Core

Separate client transport headers and targets from proxy and PC/SC dependencies.
Check exported symbols against the header, load without reader libraries and
exercise system TLS and Pyloros together. Include Linux TSan and ASan+UBSan
checks before integration. Keep the C++ and crypto symbols private. Verify
the glibc 2.28 target and C++ runtime requirements on built Linux x64 and arm64
artifacts before claiming compatibility. Reconsider 2.34 only with measured
evidence. The core release builds and signs libpyloros and the JNI bridge.
Pin the release, provenance and digests before packaging. Include license,
notice and third-party notices. Run an unchanged binary consumer from each
previous compatible release against the new library.

### OpenSSL in packaged native libraries

The following requirements apply to release builds of the SDK that embed
a private, statically linked copy of OpenSSL with hidden symbols.

* Keep `pyloros_abi_version` free of side effects. In
  `pyloros_client_open_remote`, pin the module and initialize the private
  runtime before reading or cleansing TLS credentials, even when no
  authentication attempt follows. Request
  `OPENSSL_INIT_NO_LOAD_CONFIG | OPENSSL_INIT_NO_ATEXIT` once for that
  private copy. If initialization fails, refuse to open the client.
* Keep the private runtime alive until process exit. Never call
  `OPENSSL_cleanup()` from the SDK. A worker can still be active when
  process exit begins, even if a caller has unloaded its own library handle.
  On Windows, release private OpenSSL thread-local state with
  `OPENSSL_thread_stop()` after the last operation on each worker and on
  return from an outermost C ABI call that used this private runtime.
* Do not read the host's OpenSSL configuration or load providers from
  build-machine paths. The packaged SDK does not inherit the host's FIPS
  configuration and makes no FIPS compliance claim. Deployments requiring
  FIPS need a separately validated build and provider configuration.
* Check the shipped symbol table and run TLS in the host before, during and
  after an SDK attempt. Exercise both initialization orders and check
  that the host retains its own configuration. Test process exit with an
  active worker and no client close in a subprocess with a timeout.
* Require the packaging check to verify that the build enabled the private
  OpenSSL policy. Use a test configuration with an observable effect in a
  development build as a positive control. Verify that the same
  `OPENSSL_CONF` and `OPENSSL_MODULES` cannot configure the packaged copy.

Keep the host's initialization policy for development builds that use shared
OpenSSL libraries. Leave the CLI and PAM configuration unchanged. See the
[OpenSSL initialization reference](https://docs.openssl.org/3.5/man3/OPENSSL_init_crypto/).

### Java

Use Java 17+, JNI and `AutoCloseable`. Load the bridge and its dependency
from a protected location, verifying the artifact before loading. Check
the ABI in `JNI_OnLoad`. Pass standard UTF-8 bytes with lengths and copy
inputs before returning to the JVM. Do not keep a JNI critical region
open during network or UI work. Support synchronous execution as well as a
`CompletableFuture` whose cancellation explicitly signals native cancel.
Release only once. The Java executor delivers prompts. A handler exception
must prevent ACK. Publish the binding separately through Maven Central.

### .NET

Use C# `net10.0`, NuGet ID and namespace `Pyloros`, assembly
`Pyloros.Managed.dll` and `[LibraryImport("pyloros")]`. This keeps JIT
publish output distinct from `pyloros.dll` on case-insensitive Windows.
Use two `SafeHandle` types, blittable sequential structures and explicit
lengths. Register `CancellationToken` against the attempt, keep the handle
alive across cancellation, and dispose the registration before releasing
the attempt. Let the native terminal state resolve cancellation races.
Do not block a finalizer. Use async delay between polls, with no callback
from C into the runtime.

| NuGet runtime asset | Native client |
| --- | --- |
| `runtimes/win-x64/native/` | `pyloros.dll` |
| `runtimes/linux-x64/native/` | `libpyloros.so` |
| `runtimes/linux-arm64/native/` | `libpyloros.so` |
| `runtimes/osx-arm64/native/` | `libpyloros.dylib` |
| `runtimes/osx-x64/native/` | `libpyloros.dylib` |

Run xUnit and install the built nupkg into a clean consumer on each target.
Publish and execute both JIT and Native AOT variants on matching hardware.
Check the loaded module, ABI, cancellation, successful display, early response
and failure paths. Include a same-process HTTPS request via `HttpClient`.
Keep the ASP.NET Core DI integration in a separate package in the .NET repo.

Both languages start with a console sample. Follow with an ASP.NET Core
panel and a Spring Boot service demonstrating one authorized operation
over a managed network. A Windows tray interface for the reader server
is in pyloros-dotnet, not in this repository.
