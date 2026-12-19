# PAM binding-store access

The local UID prototype supports Linux-PAM hosts that run the authentication
stack with root access to the binding store. Run enrollment as root. The
PAM application also needs access to the configured PC/SC reader under the
host's PC/SC policy. The enrolled account can be an ordinary user.

`/etc/security/pyloros` must be a directory owned by `root:root` with mode
`0700`. Each account binding must be a regular file owned by `root:root`
with mode `0600`. The module opens these files with the PAM application's
credentials. `PAM_USER` supplies the account name used for lookup.
[Linux-PAM authentication API](https://man7.org/linux/man-pages/man3/pam_authenticate.3.html)

An unprivileged application cannot traverse the production binding directory.
When the lookup fails with a permission error, the module returns
`PAM_AUTH_ERR` and logs the binding verification failure. Changing the
store's owner or mode causes its metadata check to fail.

## Unprivileged PAM hosts: `supervisor=` mode

A PAM application that cannot read the binding store can use the deadline
supervisor (`pylorosctl serve-deadline`, run as root) with
`pam_pyloros.so supervisor=/run/pyloros/reader.sock`. The supervisor reads the
binding and the card and returns only the outcome; the PAM application never
reads `/etc/security/pyloros`.

The supervisor identifies each connecting process by the kernel-supplied
`SO_PEERCRED` UID and authorizes the requested account separately
([Linux Unix sockets](https://man7.org/linux/man-pages/man7/unix.7.html)):

- A root caller (`sudo`, `login`, `su`) may request any account.
- A non-root caller may request only its own account (self-authentication).
- A login coordinator that authenticates other accounts runs under a
  dedicated service UID passed as `--delegate-uid <uid>:<user>,...` (permitting
  only those accounts) or `--delegate-uid <uid>:*` (explicit full scope for any
  valid local account). Omitting the account list (`--delegate-uid <uid>`) is
  rejected at startup.

The PAM module checks that the server is root (`SO_PEERCRED`) before sending a
request. The hardened unit [`examples/systemd/pyloros-deadline.service`](../examples/systemd/pyloros-deadline.service)
keeps `/run/pyloros` at `0700`, so only root callers reach the socket; to serve
a non-root caller, give it access to the socket directory (for example through
a group) in addition to `--delegate-uid`. See [pcsc-deadline.md](pcsc-deadline.md)
for deadlines and concurrency.

## Verification

`account_bindings` exercises real filesystem checks in a temporary directory
using synthetic bindings. `isolated_pam_stack` exercises the module through
Linux-PAM with a private service configuration, simulated card responses
and binding outcomes. The binding-error case verifies the authentication
failure and the diagnostic. The supervisor tests cover unauthorized peers,
disallowed target accounts and permitted requests with synthetic bindings.
