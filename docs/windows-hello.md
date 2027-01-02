# Approve with Windows Hello

> **Requires Pyloros 1.6.0.** Pyloros 1.5 does not have these settings and commands.

Approve a remote `sudo` or login with your Windows PIN, fingerprint or face
instead of a card. This is optional and off by default. Cards keep working.

Read [what Hello does not protect against](../SECURITY.md#known-limitations)
first. The key is always available on the Windows computer, so anyone who can
use your Windows account and your PIN can approve. A separate token protects
better.

## What you need

- Windows 11 with Windows Hello set up, and Pyloros.Tray 1.6.0 running in your
  own unlocked session. Remote Desktop sessions are refused. The tray launches
  `pylorosctl serve-proxy` with `--approval-mode jsonl --jsonl-events 4` and
  inherited anonymous pipes via `--hello-in-handle <handle>` and
  `--hello-out-handle <handle>` (`--hello-in-fd <fd>` and `--hello-out-fd <fd>`
  on POSIX).
- A Linux host that already uses [remote PAM](remote-reader.md) with this tray.
- Another way in, such as a card or a password. You need it if the Windows
  computer is lost or its key is removed.

## Turn it on

Hello must be turned on at both ends:

- **On the reader host,** add a repeatable `allow_windows_hello = <host_alias>`
  entry in `proxy.conf` for each client host that may ask for Hello. Each
  `<host_alias>` must match an `allow_client = <sha256> <host_alias>` entry.
  Hello is off by default for every client, and `Pyloros.Tray` 1.6.0 has no UI
  toggle for this setting — edit `proxy.conf` and restart the tray. When at
  least one `allow_windows_hello` entry is configured and no `--reader` or
  `reader =` is forced, `serve-proxy` starts even with no PC/SC card reader
  attached; Hello requests work and card requests return `503 Service
  Unavailable`.
- **On the Linux host,** set `windows_hello` in the remote configuration file
  that each PAM service names (default `off`). A service with another file is
  not affected:
  - `off`: ignores `/etc/security/pyloros-hello` and uses cards (protocol 4).
  - `optional`: an account with a Hello record for `server_dns_name` uses
    Hello (protocol 5); other accounts use their cards (protocol 4). If a Hello
    record exists, Linux verifies the reader host's pinned public key before
    sending the request and refuses the request if the record is unreadable or
    the request is denied — it never falls back to a card.
  - `required`: every account needs a valid Hello record for
    `server_dns_name` (protocol 5); an account without one is refused even if
    it has a card.

  The `libpyloros` SDKs (Java and .NET) and `pylorosctl remote verify` fail
  closed when `windows_hello = required`, and keep using protocol 3 card
  verification when `windows_hello = optional`. Local PC/SC PAM and
  `supervisor=` ignore `/etc/security/pyloros-hello`.

Give both hosts longer time limits too. The default of 5 seconds is too short
to compare the code and enter a PIN. The recommended settings are:

- `remote.conf`: `timeout_ms = 45000` (`pylorosctl doctor` and
  `pylorosctl hello enroll` warn when `windows_hello` is not `off` and
  `timeout_ms < 40000`).
- `proxy.conf`: `request_timeout_ms = 35000` (`pylorosctl doctor` warns when
  any client has `allow_windows_hello` and `request_timeout_ms < 30000`).
  Leave `handshake_timeout_ms` at its default (`5000`).

## Enroll

```sh
sudo pylorosctl hello enroll --config <remote.conf> --user <account>
```

1. Run the command as `root` on the Linux host. It shows a comparison code.
2. The tray displays **Windows Hello Key Registration Requested**, with the
   host, the account, `Method: Windows Hello`, and the code. Compare the code,
   then select **Approve**. Reject an enrollment that you did not start.
3. Windows asks for your PIN, fingerprint or face. Windows Hello creates a new
   key on the reader host, only for Pyloros.
4. Windows asks a second time on the same mTLS connection. This tests the new
   key. Linux saves the key only if the test succeeds, under
   `/etc/security/pyloros-hello/<account>` (`0700`/`0600`, `root:root`).

If anything fails or you cancel, Linux saves nothing and refuses duplicate
reader hosts (until revoked) or duplicate credential IDs across accounts. Start
again. During a failed or cancelled enrollment, `Pyloros.Tray` automatically
attempts to delete the newly created Windows Hello key. There is no manual
key-management button in `Pyloros.Tray` 1.6.0; any key that stays in Windows
remains useless without the Linux record.

Each account has one key for each reader host. Enroll separately on every
Linux host.

## Approve a request

1. The Linux terminal and the tray show the same code. Check the code, the
   host, the service and the account.
2. Select **Approve** in the tray. One explicit click is enough: **Approve**
   never receives initial focus or implicit `Enter` activation, and stays
   disabled for the first second. Before calling Windows Hello, the tray
   re-verifies the digest of the displayed operation.
3. Windows asks for your PIN, fingerprint or face.

Windows Hello face recognition may complete without a second click. In any
case, your decision is the click on **Approve**, so check everything before it.

Select **Reject** or cancel the Windows prompt if anything is wrong. Linux
then refuses the request. It does not ask for a card instead.

## When to refuse

- A Windows Hello prompt appears, and you did not approve this operation in
  Pyloros.Tray just before. Cancel the prompt.
- The codes differ, or the terminal shows no code.
- You do not know the host, the account or the operation.

## Remove a key

List enrolled reader hosts for an account as `root` (prints the server DNS
name, `policy=hello-1.6`, `generation`, and `server_spki_sha256`, without raw
credential IDs, user handles, or codes):

```sh
sudo pylorosctl hello list --user <account>
```

Remove the key for one reader host, or all reader hosts for an account (as
`root`):

```sh
sudo pylorosctl hello revoke --user <account> --server <server_dns_name>
sudo pylorosctl hello revoke --user <account> --all
```

There is no manual delete button in `Pyloros.Tray` 1.6.0.

Removing the key on Linux is enough to stop it, and Windows does not have to be
reachable. Do this on **every** Linux host where you enrolled it. The key that
stays in Windows is then useless.

## Replace, lose or reset the computer

- **New computer:** Pyloros does not move keys. Enroll on the new computer for
  each account and each Linux host, then remove the old keys. If the new
  computer takes over the name of the old one, remove the old keys first, as
  for a new private key below.
- **Lost or stolen computer:** remove its keys on every Linux host at once. Then
  stop trusting that reader host, as for cards: issue new certificates from a
  new CA, also for your other reader hosts. If you replace their private keys
  too, follow the next point.
- **New certificate for a reader host:** Linux saves a Hello key together with
  the name of the reader host and the public key of its certificate.
  - **Same name and same private key:** nothing changes, also with a new CA that
    the Linux host trusts.
  - **New private key:** Linux refuses the request before anything appears in
    Windows, and it does not ask for a card instead. As root, remove the saved
    key on each Linux host and enroll again. After the removal, an account with
    a card uses it again if the setting allows cards.
- **New PIN:** Changing or resetting a forgotten Windows Hello PIN has not yet
  been verified to preserve the key on every device. Have your other way in
  ready before you try.

## Go back to cards

Set `windows_hello = off` (or remove it) on the Linux host. Cards need no
change.

Before you install Pyloros 1.5 again, remove `windows_hello` from
`remote.conf` and every `allow_windows_hello` entry from `proxy.conf`. Version
1.5 refuses a configuration file with a setting that it does not know.
