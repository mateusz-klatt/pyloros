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

## Option for unprivileged PAM hosts

If a deployment requires an unprivileged PAM host, move verification into a
local service that can read the existing store and access the reader. Use a
filesystem Unix socket in a root-owned runtime directory and restrict socket
access to the intended service accounts. Identify each connecting process
by the kernel-supplied UID from `SO_PEERCRED`. Authorize the requested PAM
account separately. [Linux Unix sockets](https://man7.org/linux/man-pages/man7/unix.7.html)

- For self-authentication, resolve the peer UID to its local account and
  authorize verification of that account.
- For a login coordinator that authenticates other accounts, run it under
  a dedicated service UID and configure its permitted target accounts.
- Return the verification outcome. The service reads the card through its
  configured reader, keeps the binding data private and leaves enrollment to
  the administrator. Coordinate reader deadlines and concurrency with
  [#13](https://github.com/mateusz-klatt/pyloros/issues/13).

## Verification

`account_bindings` exercises real filesystem checks in a temporary directory
using synthetic bindings. `isolated_pam_stack` exercises the module through
Linux-PAM with a private service configuration, simulated card responses
and binding outcomes. The binding-error case verifies the authentication
failure and the diagnostic. A future local service also needs tests for
unauthorized peers, disallowed target accounts and a permitted request,
using synthetic bindings and a private PAM stack.
