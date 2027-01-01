# Approve with Windows Hello

> **Planned for 1.6.0.** Pyloros 1.5 does not have these settings and commands.

Approve a remote `sudo` or login with your Windows PIN, fingerprint or face
instead of a card. This is optional and off by default. Cards keep working.

Read [what Hello does not protect against](../SECURITY.md#known-limitations)
first. The key is always available on the Windows computer, so anyone who can
use your Windows account and your PIN can approve. A separate token protects
better.

## What you need

- Windows 11 with Windows Hello set up, and Pyloros.Tray running in your own
  unlocked session. Remote Desktop sessions are refused.
- A Linux host that already uses [remote PAM](remote-reader.md) with this tray.
- Another way in, such as a card or a password. You need it if the Windows
  computer is lost or its key is removed.

## Turn it on

Hello must be turned on at both ends:

- **On the reader host,** for each client host that may ask for it.
  TODO(names): the setting, and where it is in the tray.
- **On the Linux host,** for each PAM service, in the remote configuration file
  that the service names. A service with another file is not affected.
  TODO(names): the setting. It has two levels. With the first, an account that
  has a Hello key for this reader host uses Hello, and the other accounts use
  their cards. With the second, every account needs a Hello key, and an account
  without one is refused even if it has a card. Linux also refuses the request
  if it cannot read the saved key. It does not use the card instead.

Give that file a longer time limit too. The default of 5 seconds is too short
to compare the code and enter a PIN. TODO(names): the tested values.

## Enroll

TODO(names): the command.

1. Run the command as root on the Linux host. It shows a comparison code.
2. The tray shows that this is an **enrollment**, with the host, the account
   and the code. Compare the code, then select **Approve**. Reject an
   enrollment that you did not start.
3. Windows asks for your PIN, fingerprint or face. Windows Hello creates a new
   key on the reader host, only for Pyloros.
4. Windows asks a second time. This tests the new key. Linux saves the key
   only if the test succeeds.

If anything fails or you cancel, Linux saves nothing. Start again. Windows may
keep the new key, which is useless without the Linux side.
TODO(names): how to delete it in the tray.

Each account has one key for each reader host. Enroll separately on every
Linux host.

## Approve a request

1. The Linux terminal and the tray show the same code. Check the code, the
   host, the service and the account.
2. Select **Approve** in the tray. TODO(owner): is one click enough, or does
   the person also type the code from the terminal?
3. Windows asks for your PIN, fingerprint or face.

TODO(test): does Windows wait for a click after it recognizes your face? In any
case, your decision is the click on **Approve**, so check everything before it.

Select **Reject** or cancel the Windows prompt if anything is wrong. Linux
then refuses the request. It does not ask for a card instead.

## When to refuse

- A Windows Hello prompt appears, and you did not approve this operation in
  Pyloros.Tray just before. Cancel the prompt.
- The codes differ, or the terminal shows no code.
- You do not know the host, the account or the operation.

## Remove a key

TODO(names): the command on the Linux host, and the button in the tray.

Removing the key on Linux is enough to stop it, and Windows does not have to be
reachable. Do this on **every** Linux host where you enrolled it. The key that
stays in Windows is then useless. You can delete it there too.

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
- **New PIN:** TODO(test): does the key survive a changed PIN and a PIN that was
  reset because it was forgotten? Have your other way in ready before you try.

## Go back to cards

Turn the setting off on the Linux host. Cards need no change.

Before you install Pyloros 1.5 again, remove the new settings on both hosts.
Version 1.5 refuses a configuration file with a setting that it does not know.
