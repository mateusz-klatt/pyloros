# Bounded reader operations from Linux PAM

The current PAM module enumerates readers and reads the card in the caller's
process. A deadline must cover reader enumeration, connection, card exchange,
disconnect and context release. The pcsc-lite cancellation API covers a
card-state wait on the same context. The rest of the operation needs a separate
process if PAM is to return while PC/SC is still blocked.
[pcsc-lite API](https://pcsclite.apdu.fr/api/group__API.html)

## Supervised operation

The prototype uses a private Unix-domain sequenced-packet socket. Each request
is a bounded UTF-8 JSON frame carrying an `attempt_id`, target `account` name
(validated with the same 1–32 byte ASCII rule as enrollment), and caller
`deadline_ms` budget. The reply echoes `attempt_id` and `account` along with
one outcome: `ok`, `unavailable`, `deadline`, `busy`, `unauthorized` or
`service_error`. The client enforces one monotonic deadline across connecting,
sending and receiving, and rejects any reply that arrives past its deadline or
does not match its active `attempt_id` and `account`.

Before admitting an operation or touching a reader, the supervisor reads the
kernel-supplied caller credentials with `SO_PEERCRED` and applies the local
caller policy in [pam-binding-access.md](pam-binding-access.md):

- Root (`uid == 0`) may request verification for any valid target account.
- Configured dedicated service UIDs may request verification only for their
  explicitly permitted target accounts, or for any valid account when
  explicitly configured with `<uid>:*`.
- Any other unprivileged caller is restricted to self-authentication for the
  account resolved from its own peer UID.

Unauthorized callers, malformed frames and already-expired requests
(`deadline_ms <= 0`) are rejected before reserving the reader slot.

The supervisor owns one worker slot and rejects overlapping operations as
`busy`. It starts a worker process from service configuration with a timeout
clamped to `min(operation_timeout, deadline_ms)`. On expiry it replies
`deadline` to the client and kills the worker. It also kills the worker if the
client disconnects first. Both paths retain the slot as `busy` until a
nonblocking poll reaps the worker. The supervisor skips connections that closed
before sending a request frame. The prototype's worker simulates the entire
reader backend.

When using real PC/SC, the service may still be executing a driver call after
the worker exits. After any forced stop (deadline expiry or mid-operation
client disconnect), the supervisor places the reader into a quarantined state
and returns `unavailable` without starting new workers until an explicit
`recovery_probe` confirms backend recovery (failing closed if no recovery probe
is configured). Supervise the worker and PC/SC service together so a
replacement service cannot reuse an old worker's slot. The pcsc-lite daemon
runs the transmit call before replying to its client.
[pcsc-lite daemon](https://github.com/LudovicRousseau/PCSC/blob/master/src/winscard_svc.c)

## Linux PAM compatibility

A production endpoint depends on an always-available local service and a PAM
host that can access its socket. Service credentials authorize which local
account a caller can verify, including when a privileged PAM host or dedicated
login coordinator acts for another user. Coordinate the socket and
binding-store policy with [pam-binding-access.md](pam-binding-access.md) (#18)
and the reader presentation policy with
[card-presentation.md](card-presentation.md) (#17). Exercise the pilot against
a private PAM stack before choosing a default. Test privileged login and sudo,
and evaluate each intended unprivileged PAM host with its actual credentials.
Service or reader failures must fail the configured reader factor. Operational
diagnostics report the outcome without account names, card values or proof
data.

## Production Linux C++20 supervisor (`pylorosctl serve-deadline`)

On Linux, the `pyloros_deadline` library (`src/deadline_supervisor.{hpp,cpp}`) and
the `pylorosctl serve-deadline` command (`src/deadline_cli.{hpp,cpp}`) implement
the same bounded `SOCK_SEQPACKET` + `SO_PEERCRED` protocol in C++20:

- Validates framed UTF-8 JSON requests (`<= 512` bytes), caller credentials
  (`struct ucred` with unsigned `uid_t`/`gid_t`, rejecting `pid <= 0` and
  invalid IDs), and delegated caller policies (`--delegate-uid <uid>:<user1,user2,...>`
  or `--delegate-uid <uid>:*`) before touching any reader state.
- Runs a single-slot non-blocking `poll()` event loop with bounded pending
  handshakes and immediate `POLLRDHUP` client-disconnect detection.
- Executes each cryptographic verification attempt in an isolated forked child
  process (`PosixProcessWorker`), running multi-token fresh card presentation
  (`PilotReader` + `pyloros_token`, zero legacy UID fallback) and terminating
  hung workers with `SIGKILL` followed by recovery-probe quarantine.

Validate options offline or start the supervisor in a private runtime directory:

```sh
pylorosctl serve-deadline --socket /run/pyloros/reader.sock --timeout-ms 15000 --check-config
sudo pylorosctl serve-deadline --socket /run/pyloros/reader.sock --timeout-ms 15000
```

## Run the evaluation

The prototype uses Python's standard library on Linux. Run its simulated
tests without a card or a PAM configuration change.

```sh
python3 -B examples/pcsc-deadline/test_reader_deadline.py -v
```

For a two-process trial, create a private directory with `mktemp -d` and
substitute its absolute path for `PRIVATE_DIR`. Start the supervisor in one
terminal and send a request from another.

```sh
python3 -B examples/pcsc-deadline/reader_deadline.py serve PRIVATE_DIR/reader.sock delayed
python3 -B examples/pcsc-deadline/reader_deadline.py request PRIVATE_DIR/reader.sock
```

The client reports `deadline` and returns status 1. Start the server with
`ok`, `disappeared` or `crash` to try the other worker outcomes. Stop the
supervisor with Ctrl+C.
