# Shared ABI fixtures

These are synthetic contract examples for C, JNI and .NET. See the [design](../../docs/c-abi.md)
and [header](../../include/pyloros/pyloros.h). No network, reader, account, certificate or
token data is needed. From the repository root run

```sh
python3 tests/abi/check_contract.py
printf '#include <pyloros/pyloros.h>\n' | cc -std=c11 -Iinclude -pedantic-errors -x c -fsyntax-only -
printf '#include <pyloros/pyloros.h>\n' | c++ -std=c++20 -Iinclude -pedantic-errors -x c++ -fsyntax-only -
```

The [C11 and C++20 consumer](consumer/README.md) checks signatures, field
types, offsets and alignment. Its CTest target also runs the model.

The checker validates the fixture against the header and a deterministic model.
It does not load a library or evaluate a real proof. Each binding will need
its own runner using the same steps against a controlled backend. Record
integration and hardware results separately.

## Interpreting cases.json

Each trace starts with a fresh open client and one started attempt, except
for `invalid_input`, which describes a single fault injected before start.
Override the defaults per trace. Expand `profiles` into separate runs with
two distinct keys of that kind in enrollment order and a policy allowing that
kind. EMV fixtures assume the caller has fulfilled the password and lockout
policy. The default profile is PIV. Inputs and time are synthetic.

| Step | Driver behavior |
| --- | --- |
| `at:N` | Advance the monotonic clock to absolute millisecond N. Check expiry before the next operation. |
| `http102`, `http102_short`, `http102_bad` | Deliver a reservation, one with 5 s left, or a malformed reservation. |
| `http102+proof:N` | Deliver both messages in the same read. |
| `http:N`, `net:reason` | Inject a final non-success status or connection, CA or DNS identity failure. |
| `proof:N` | Deliver a synthetic valid response for the zero-based key index N. `other` is an unknown key, `outside-policy` a forbidden kind and `trailing` a malformed response. |
| `proxy:no-profile-support` | Simulate an incompatible proxy. |
| `http:422`, `http:422-unversioned` | Profile denial with v3 confirmed or a 422 without a version header. |
| `get`, `ack`, `ack_bad` | Fetch the prompt, report display with its ID, or use a different ID. A bare ACK before get uses a guessed ID. |
| `poll:STATE[:N]` | Expect a successful call and state. For VERIFIED also check the original key index N and matching profile. Check result_flags (default 0, bit 1 for an early response). All other states carry NO_KEY, zero profile and zero flags. |
| `cancel`, `release`, `client_release`, `start_same` | Call the named operation. The latter starts another attempt on the original client. |
| `operation:E_NAME` | Expect this call error. Unsuffixed calls expect OK. Names omit the PYLOROS_ prefix. |
| `mutate_inputs` | Replace the caller's buffers and key list after start. The original snapshot must survive. |
| `dns_hold`, `dns_resume` | Hold or release the resolver barrier. A cancelled job must never open a socket on resumption. |
| `no_io`, `no_token_io`, `zero_handle` | Assert no network activity, no token interaction, or an invalid start output respectively. |

`integration` lists additional tests requiring a real runner, two or more
attempts, a package, an application or OS facilities. Each has a setup and
a separate observable outcome. Keep their IDs stable when adding coverage.
