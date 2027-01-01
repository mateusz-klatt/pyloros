# Operation-bound approval (protocol 4)

**New in 1.5.0.** The proxy, Windows Tray and remote PAM client support
protocol 4. Remote PAM in 1.4.0 uses protocol 2.
[Upgrade the reader host first](#peers-of-different-versions).

This design answers the five open items of
[`pyl6-approval-binding.md`](pyl6-approval-binding.md) for Linux-PAM requests.
Decisions P1A and P2A stay as they are. Before deploying, review the
[migration and its limits](#to-confirm-before-a-release). Release acceptance
requires independent security review and a physical token trial on both
client hosts.

## What it does

For remote PAM requests, the person at the reader sees the authenticated
host alias, a comparison code, the **PAM service and account**, and, when
provided, **who started the request and on which terminal**. The client
and proxy each bind that description to the challenge used for the code
and the token proof. Check the fields as well as both codes before tapping.

## Scope

- In scope: remote mode of `pam_pyloros.so` (`remote=`), `serve-proxy`, the
  proxy console and Pyloros.Tray.
- Not in scope: local PAM mode and `supervisor=` mode (there is no remote
  display), the C ABI, the Java and .NET SDKs and `pylorosctl remote verify`
  (they stay on protocol 3), and the approval of software publication (P2A; it
  reuses this format later with its own `kind`).
- The code that reads payment cards and lets them sign is not changed. It
  receives a 32-byte challenge as before.

## Terms

| Name | Meaning |
| --- | --- |
| `N` | The 32-byte random nonce that the client library generates for one attempt. |
| `D` | The canonical bytes of the operation description. |
| `op_digest` | `SHA-256(D)`, 32 bytes. |
| `C` | The bound challenge, 32 bytes. The token signs it and the comparison code is derived from it. |

## The description (open items 1 and 5)

### Fields

| Tag | Field | Source in PAM | Required | Length | What it is worth |
| --- | --- | --- | --- | --- | --- |
| `0x01` | `service` | `PAM_SERVICE` | yes | 1–64 | The PAM application chooses it in `pam_start`. As trustworthy as that application. |
| `0x02` | `account` | `PAM_USER` | yes | 1–32 | The account that is being authenticated. The module already uses it to find the enrolled keys. |
| `0x03` | `requester` | `PAM_RUSER` | no | 1–64 | The user who started the application, as the application reports it. |
| `0x04` | `tty` | `PAM_TTY` | no | 1–64 | The terminal, as the application reports it. Information only. |

Important for `sudo`: by default `sudo` authenticates the **invoking** user, so
`account` is the invoking user and not the target account. `sudo` does not give
the target account or the command to PAM. For `su`, `account` is the target
account and `requester` is the invoking user.

The command line of `sudo` is **not** a field:

- PAM does not receive it. Reading `/proc/self/cmdline` gives the arguments the
  user typed, not what the `sudoers` policy runs (`sudo -s`, `sudo -i`,
  `sudoedit`, aliases).
- One approval opens the `sudo` time stamp (15 minutes by default). Later
  commands run without a tap. A displayed command would promise a limit that
  does not exist.
- Arguments can contain secrets. They would go to the reader host and into
  its history.

Binding a command needs a `sudo` approval plugin. That is a separate design.

The remote host address (`PAM_RHOST`) is not a field in this version. Tags
`0x05`–`0x7f` are reserved.

All four values come from the PAM application. In remote mode the module needs
root-only files (`/etc/pyloros/remote`, `/etc/security/pyloros`), so the
application runs as root. The fields are as trustworthy as that root process.
They are not a statement by the kernel.

### Character and size rules

- Every value consists only of these ASCII characters:
  `A–Z a–z 0–9 . _ : / @ + -`. No space, no quote, no backslash, no control
  character, no byte above `0x7e`. So a value needs no escaping in JSON, on a
  console or in a window, and there is no Unicode normalisation to get wrong.
- `account` must also pass the existing account rule
  (`pyloros::detail::valid_account_name`).
- A PAM item that is null or empty counts as absent.
- If a required item is absent, or any present item breaks a rule, the module
  does **not** start a request. It does not shorten or replace the value.

### Canonical bytes `D`

Protocol 4 accepts only kind `0x01`. The table distinguishes the existing
encoding from values reserved for future trials.

| Kind | Purpose | Scope |
| --- | --- | --- |
| `0x01` | PAM authentication | Protocol 4, as specified below. |
| `0x02` | Native credential enrollment | [Proposed native exchange](hello-approval.md#enrollment-fixtures) only. Protocol 4 must reject it. |

Software publication has no assigned kind. Field tags have a separate
numbering space, so the account field keeps tag `0x02` in both designs.

```
D = 0x01              format version
 || 0x01              kind: 1 = PAM authentication
 || field*            each: tag (1 byte) || length (1 byte) || value
```

- Fields appear in ascending tag order, each tag at most once.
- `service` and `account` are present. An absent optional field is left out.
  There is no field of length zero.
- Nothing follows the last field. The longest `D` has
  `2 + 3 × (2 + 64) + (2 + 32) = 234` bytes, and this is the limit. The
  shortest has 8 bytes.

A decoder accepts exactly these bytes and nothing else: wrong version, wrong
kind, unknown tag, tag out of order, repeated tag, missing required field,
length zero, length above the limit of the field, a character outside the
set, a length that runs past the end, or trailing bytes all fail. So for every
accepted `D`, encoding the decoded fields gives the same bytes again.

### Hash construction

```
op_digest = SHA-256(D)
C         = SHA-256("Pyloros operation binding v1" || 0x00 || N || op_digest)
```

The label is 28 ASCII characters followed by one zero byte, so the hash input
has `29 + 32 + 32 = 93` bytes.

`C` replaces the challenge of protocols 2 and 3 everywhere after this point:

- the token signs `C` with the unchanged token profiles (`piv-p256`:
  `SHA-256("Pyloros PIV authentication v1\0" || C)`; the EMV profiles derive
  their 4-byte value from `C` with the unchanged function),
- both sides derive the comparison code with the unchanged exporter label
  `EXPORTER-pyloros-approval-v1` and `C` as context,
- the client verifies the proof against `C`.

The client computes `C` from its own `N` and its own `D`. The proxy computes
`C` from the `N` and `D` it received. Nobody sends `C`.

Domain separation: in protocols 2 and 3 the signed value is a random number
from the verifier. In protocol 4 it is the output of a hash with a label of
its own. A protocol 4 proof passes as a protocol 2 or 3 proof only if a
verifier draws exactly `C` as its random challenge. The other direction needs
the fresh `N` of the victim, which only travels inside mutual TLS to the
reader host.

### Test vectors

`N` is `00 01 02 … 1f` in all three.

| Fields | `D` (hex) | `op_digest` | `C` |
| --- | --- | --- | --- |
| `service=sudo`, `account=alice`, `requester=alice`, `tty=/dev/pts/3` | `010101047375646f0205616c6963650305616c696365040a2f6465762f7074732f33` | `348cfed938fa6eab6401596be7f8301c378936801d6e1517f7220159c3c353b7` | `9cd1abdc6f1a87e45c24b6f093212085f8618816b679aa79a18ae44519e600fc` |
| `service=sshd`, `account=root` | `01010104737368640204726f6f74` | `41dde3da5557b2db3acb9a32b4192ca428950be3606e354808cc82f7d75d79f0` | `85544f3f25c1b31299f81a3752ecdf8d94b17af73b6650a002cdf9a70a43096d` |
| `service=su`, `account=root`, `requester=alice` | `0101010273750204726f6f740305616c696365` | `b7c0cc4cc745146ba94431f3c3fa831463d82e706fde992a3289c7599901d6c2` | `28113a4dd8912afef0bacaa06838fad6c55f8c87e8efd1480c8252c26226e615` |

The C++ library and the tray must both pass these vectors.

## Protocol 4 (open items 2 and 3)

### Request

Same path and same 32-byte body as before. The body is `N`.

```
POST /v1/pyloros/challenge HTTP/1.1
Host: <host>
X-Pyloros-Protocol: 4
X-Pyloros-Token-Kinds: <list, same rules as protocol 3>
X-Pyloros-Operation: <D as lowercase hex, 16 to 468 characters>
Content-Type: application/octet-stream
Content-Length: 32
Connection: close
```

- `X-Pyloros-Token-Kinds` and `X-Pyloros-Operation` are both required, each
  exactly once. The PAM module sends the kinds of the keys enrolled for
  `account`.
- The proxy answers `400` before it reserves the reader if a header is
  missing, repeated or malformed, if the hex is not lowercase or has an odd
  length, or if `D` does not decode.
- A protocol 2 or 3 request that carries `X-Pyloros-Operation` gets `400`.
- The mutual TLS session authenticates the client and protects `N` and `D` on
  the way. The proxy shows the host name from its allowlist, as today. The
  description contains no host name.

### Responses

As in protocol 3, with `X-Pyloros-Protocol: 4` on the `102`, on the `200` and
on a `422`. The client requires this header on all three responses. Exactly one
`102` precedes a `200`.

### Peers of different versions

No side negotiates and no side falls back. A protocol 4 client never repeats
a request with protocol 2 or 3.

| Client | Proxy | Result |
| --- | --- | --- |
| 2 or 3 | 1.3.x or 1.4.0 | Existing behavior. |
| 2 or 3 | with protocol 4 | Accepted. The display says that the operation is not stated. |
| 4 | 1.3.x or 1.4.0 | `426` before reservation. PAM reports a version mismatch. |
| 4 | with protocol 4, console mode | Bound request. |
| 4 | with protocol 4, JSONL mode with `--jsonl-events 3` | Bound request. |
| 4 | with protocol 4, JSONL mode without `--jsonl-events 3` | `426` before the reservation: the display cannot show the operation. |

**Upgrade the reader host first.** Restart the new proxy in console mode
or update Tray and its bundled proxy together. Confirm the display can
show operations before upgrading remote PAM clients. Test with a private
PAM service and a recovery path on each client before using it for `sudo`.
A successful `doctor --connect` or `remote verify` does not test protocol 4.
If you need to roll back, restore the older clients before the reader host.

A later step can add `require_operation = yes` to `proxy.conf`. Then the proxy
answers `426` to protocols 2 and 3. It is off by default, because the SDKs
use protocol 3.

## Display (open items 3 and 4)

### Who is trusted

The reader host is trusted, as [`SECURITY.md`](../SECURITY.md) says. The
trusted view is the proxy console, or Pyloros.Tray together with the proxy it
started. They run as the same user on the same host and talk over the pipes of
the child process. The requester is remote. It can influence the display only
through the four values, and the character rule limits those.

The proxy gives the view the fields and `op_digest`. It does not give it `N`,
`C` or the signature.

### Console mode

The request line gains one bracket after the protocol bracket:

```
Approval requested: [ws-a] code 7K3M-9QXA (15s) [protocol v4, profiles piv-p256] [service sudo, account alice, requester alice, tty /dev/pts/3] - tap token to approve, or type 'r' + Enter to reject.
```

Absent optional fields are left out. For a protocol 2 or 3 request the bracket
is `[operation not stated]`. The proxy prints the bytes it hashed, so the
console needs no second check.

### JSONL mode

`serve-proxy --approval-mode jsonl --jsonl-events 3` tells the proxy that the
view can check and show an operation. The option exists already: `1` is the
default with the events of 1.3, and `2` adds `tap_again` (see
[Remote reader](remote-reader.md)). `3` adds to that.

With `--jsonl-events 3`, a `requested` event has these extra members:

```json
{"type":"requested","client":"ws-a","id":7,"code":"7K3M-9QXA","remaining_ms":15000,"protocol":4,"op":{"kind":"pam","service":"sudo","account":"alice","requester":"alice","tty":"/dev/pts/3"},"op_digest":"348cfed938fa6eab6401596be7f8301c378936801d6e1517f7220159c3c353b7"}
```

- `protocol` is `2`, `3` or `4` on every `requested` event.
- `op` and `op_digest` are present only for protocol 4. In `op`, absent
  optional fields are left out.

The view must do this before it shows a protocol 4 request:

1. Check every value in `op` against the character and size rules.
2. Build `D` from the values it is going to show and compute `SHA-256(D)`.
3. Compare the result with `op_digest`.
4. If they are equal, show the fields and the code and send
   `{"type":"displayed","id":7,"op_digest":"<the digest it computed>"}`.
5. Otherwise show nothing from the request and send
   `{"type":"reject","id":7}`.

The proxy accepts a tap for a protocol 4 request only after a `displayed`
command whose `op_digest` equals its own. A `displayed` command with a
different digest, or without one, ends the request like a reject: event
`rejected`, HTTP `403`, and the line
`operation display check failed` on stderr. For a protocol 2 or 3 request the
`displayed` command has no `op_digest`, as today; one with a digest ends the
request the same way.

The tray shows a bound request like this (wording, not layout):

```
Approval request from ws-a
Service:       sudo
Account:       alice
Requested by:  alice
Terminal:      /dev/pts/3
Code:          7K3M-9QXA
```

For protocol 2 or 3 it shows `Operation: not stated (older client)` in place
of the four lines. Tray displays plain text (`UseMnemonic = false`). It
verifies the actual labels before showing the window and again before
acknowledging the request. It clears the fields on close and omits the
operation and comparison code from Recent Activity. The proxy writes the
fields only to the console prompt or the `requested` event.

## What the user sees when the check fails

| Case | At the reader | In the PAM application |
| --- | --- | --- |
| The module cannot build the description (item missing, too long, bad character) | Nothing; no connection is made | `Pyloros: this login cannot be described to the reader.` Syslog: `Cannot describe the PAM operation for the Pyloros reader` |
| Proxy older than protocol 4, or tray without `--jsonl-events 3` | A `426` line in the proxy diagnostics | `Pyloros: this host and the reader run different Pyloros versions. Upgrade both.` |
| The profiles do not overlap or the token's profile is excluded | HTTP `422` | `Pyloros: the reader does not allow this token profile.` |
| The proxy cannot decode the description | A `400` line in the proxy diagnostics | `Pyloros: the reader returned an error.` |
| The view computes another digest | The tray shows `Request from <host> rejected: the operation could not be checked.` | `Pyloros: the request was rejected at the reader.` |
| Client and reader host hold different descriptions in spite of all checks | The codes differ; the user should not tap | After a tap: `Pyloros: this token is not enrolled for this account.` The proof cannot verify, and the client cannot tell this case from a wrong token. |

In every case `sudo` goes on as after any failed tap: to the password, or it
fails if the tap is required. Syslog texts stay fixed strings without names.

## Threats

Covered:

- **A request from the same host that is not yours.** Another user or
  process on an enrolled client starts `su`, `sudo` or a login while you
  expect your own prompt. The reader now shows another service, account,
  requester or terminal.
- **Display and signature that do not match.** The view hashes what it shows,
  and the proxy accepts a tap only for that digest. The code on both sides
  comes from `C`.
- **A proof used for another operation on the same client.** The client
  verifies against the `C` of its own description. With `piv-p256` this has
  the full strength of SHA-256.
- **Requests without a description are visible** as "operation not stated".

Not covered:

- **A compromised reader host.** It computes the digest, the code and the
  display.
- **Root on the client host.** It can state any field.
- **A PAM application that reports wrong items.** The module passes on what
  the application set.
- **What happens after the authentication.** The command and the target
  account of `sudo` are not bound, and the `sudo` time stamp lets later
  commands run without a tap.
- **EMV tokens.** The card signs only 4 bytes derived from `C`. The display
  check and the code keep their full strength, but the card signature binds
  the description with 32 bits only. Whoever chooses `N` and `D` can find a
  second description with the same 4 bytes in minutes. This does not help an
  attacker in a login, where the verifier chooses both. It is the reason why
  publication approval stays `piv-p256` only (P2A).
- **A user who does not read the display.** The code still has 40 bits and
  still relies on a person comparing it.
- **SDK requests.** They stay on protocol 3 and are shown as not stated.
- **`sshd` versions that hold back the prompt** (see `SECURITY.md`).

## To confirm before a release

1. **The upgrade order is hard.** A new PAM module does not work with an older
   reader host. There is no fallback: with one, nobody would notice that the
   description is missing.
2. **`sudo` shows neither the command nor the target account.** The person at
   the reader sees `service sudo`, their own account and the terminal.
3. **EMV tokens bind the description with 32 bits only.** `piv-p256` binds it
   fully.
4. **Names outside the character set are refused.** For example, a domain
   account such as `DOMAIN\user` in `PAM_RUSER` ends the attempt before it
   reaches the reader.

## Steps

1. **This document.** Done.
2. **Library.** Done: `include/pyloros/operation.hpp` and `src/operation.cpp`, the
   description type, `encode`, `decode`, `digest` and `bind_challenge`. Tests:
   the three vectors, every decoder rule above with one failing input each,
   and `decode(encode(x)) == x` over the limits.
3. **Proxy.** Done. Protocol 4 in the request and response framing of
   `remote_reader`, the dispatch in `remote_transport` (compute `C`, carry
   the description in `ApprovalRequest` and `ApprovalEvent`), the console
   line, `--jsonl-events 3` with `protocol`, `op`, `op_digest` and the
   checked `displayed` command, and `426` for protocol 4 in JSONL mode
   without the option. Protocols 2 and 3 behave as before apart from the
   `[operation not stated]` bracket.
4. **Tray.** [Merged in pyloros-dotnet #54](https://github.com/mateusz-klatt/pyloros-dotnet/pull/54).
   Tray starts its bundled proxy with `--jsonl-events 3`, checks the digest
   and shows the fields.
5. **Client.** In 1.5.0, `pam_pyloros.so` builds the description and
   selects the profiles of the enrolled keys. `request_remote_proof` sends
   protocol 4 when the endpoint has a description. It sends `N` on the wire
   and uses `C` for the comparison code and local verification.
6. **Later.** `require_operation` in `proxy.conf`, an operation for
   `pylorosctl remote verify`, the C ABI and the SDKs, and publication
   approval with its own `kind`.

## Acceptance cases

Library:

- The three vectors give the listed `D`, `op_digest` and `C`.
- Each decoder rule rejects its failing input; no input longer than 234 bytes
  is accepted.

Proxy, with a simulated reader:

| Case | Expected result |
| --- | --- |
| Protocol 4 request with a valid description, console mode | The line shows the four fields; the signed challenge and the code come from `C`; `200` with `X-Pyloros-Protocol: 4`. |
| The same request, but the client derives the code from `N` | The codes differ. |
| Protocol 4 without `X-Pyloros-Operation`, with it twice, with uppercase hex, with a `D` that breaks each decoder rule | `400`, no reservation, no token contact. |
| Protocol 2 or 3 with `X-Pyloros-Operation` | `400`, no reservation. |
| Protocol 4 in JSONL mode without `--jsonl-events 3` | `426`, no reservation. |
| Protocol 4 in JSONL mode with the option, `displayed` with the right digest | The tap is accepted after the command. |
| The same, `displayed` without a digest or with another digest | `rejected`, `403`, zero signing calls. |
| Protocol 3 in JSONL mode with the option | `requested` has `"protocol":3` and no `op`; a plain `displayed` is accepted. |
| Protocol 2 or 3 in JSONL mode without the option | Byte for byte the 1.3 events. |

Client:

| Case | Expected result |
| --- | --- |
| Protocol 4 client against a pinned 1.3.2 proxy | `426`, no reservation, no second request. |
| `200` without `X-Pyloros-Protocol: 4`, or a second `102` | Protocol error, no success. |
| A proof over `N`, or over the `C` of another description | Not verified. |
| `PAM_SERVICE` missing, a value of 65 characters, a value with a space, a `PAM_RUSER` with a backslash | The module makes no connection and returns `PAM_AUTH_ERR`. |
| `PAM_RUSER` and `PAM_TTY` null or empty | The request has only `service` and `account`. |
| `sudo` through the isolated PAM stack | `service=sudo`, `account` is the invoking user. |
