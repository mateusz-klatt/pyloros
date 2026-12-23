# Hardware trial checklist

A short manual check with real readers and tokens before a release. Run it on
the merged `master` commit that will be released (`pylorosctl --version` prints
the release version). It takes about 15 minutes for the required parts.

## Safety rules

- The required parts use only the test PAM services through `pamtester`
  (`pyloros-remote-test`, `pyloros-test`, `pyloros-supervised-test`). Do not
  change `/etc/pam.d/sudo`, `common-auth`, or `sshd` outside the optional part D.
- Nothing is written to or reset on any token. A PIV tap only signs the
  challenge. An EMV tap runs a zero-amount exchange with a cryptogram and
  increments the card's transaction counter (`9F36`). Never reset a token,
  write a PIV slot, or change a PIN, PUK, or management key. The Mastercard
  CDA and Visa fDDA rows are optional: the card owner decides whether to tap.
- Never record card UIDs, PANs, cardholder names, ATRs, challenges,
  signatures, or private keys in notes, issues, or pull requests.
- Keep a root shell open (`sudo -i`) for the whole trial. On WSL,
  `wsl -u root` from Windows opens one whatever the PAM state.

## Preparation (2 minutes)

- **Reader host** (Windows, macOS, or Linux): `pylorosctl serve-proxy --config
  <proxy.conf>` with `handshake_timeout_ms = 5000` and `request_timeout_ms = 15000`,
  built from the **same tested commit** as the Linux client. `pylorosctl --version`
  cannot show this, because builds from other commits of the same release
  print the same version. A proxy built
  before the reservation confirmation (`102`) never shows the code on the client:
  A1 then fails with `cannot reach the reader` after a tap, or with
  `no token was presented in time` without one.
- **Linux client host:** `sudo cmake --install build` from the tested commit,
  the three services installed from `examples/pam.d/`, and the client TLS files
  in `/etc/pyloros/remote/` (`0700` directory, `0600` files) with
  `timeout_ms = 22000` in `remote.conf`, so the proxy's `504` arrives before the
  client gives up.
- Check the connection first. On the Linux client, `sudo pylorosctl doctor
  --remote-config /etc/pyloros/remote/remote.conf --connect` prints
  `[OK]   Remote connection: the proxy accepts this host (its reader and version were not checked)`.
  The proxy prints `Rejected before reservation: [<host-alias>] HTTP 426 (Unsupported
  protocol version).` for it. This is expected and not a failure.
- If a deadline supervisor from an earlier build is running, restart it after
  installing: `sudo systemctl restart pyloros-deadline.service`.
- The test account `<user>` has enrolled keys: `sudo pylorosctl list-keys <user>`.

Wait 2 seconds before the next attempt after one that failed: in remote mode after any reservation that gave no signature, with the supervisor after any attempt that did not succeed. A retry inside
that window gets `the reader is busy` — that is expected, not a failure.

## Part A — remote mode (`pyloros-remote-test`, about 6 minutes)

Run `sudo pamtester pyloros-remote-test <user> authenticate` on the Linux
client for each step.

**A0. Wrong password.** Type a wrong Unix password.
Expected: `Authentication failure`, and **no** `Approval requested` line on the
proxy console.
`[ ] PASS / [ ] FAIL`

**A1. Approval (repeat for each token profile).** Type the right password.
Expected, in this order:

1. Proxy console:
   `Approval requested: [<host-alias>] code <XXXX-XXXX> (<N>s) [protocol v2, profiles <allowed-token-kinds>] - tap token to approve, or type 'r' + Enter to reject.`

   With the default proxy policy, `<allowed-token-kinds>` is
   `piv-p256,emv-mastercard-cda,emv-visa-fdda`. If you configured
   `allowed_token_kinds`, expect that subset in the prompt and after the
   code on the proxy's terminal result lines.
2. Linux client:
   `Pyloros: request code <XXXX-XXXX> via reader <server_dns_name> (<N>s). Tap your token only if the reader shows the same code, and hold it there until the result appears.`

Check that the codes match, then tap the enrolled token. Expected: proxy prints
`Approved: [<host-alias>] code <XXXX-XXXX>.` and the client prints
`pamtester: successfully authenticated`.

- PIV P-256 (YubiKey slot `9E`): `[ ] PASS / [ ] FAIL`
- Mastercard CDA (Walletmor), optional: `[ ] PASS / [ ] FAIL / [ ] SKIPPED`
- Visa fDDA, optional: `[ ] PASS / [ ] FAIL / [ ] SKIPPED`

**A1a. Fresh presentation (PIV, required).** Put the PIV token on the reader
*before* starting the attempt and leave it there. Type the password.
Expected: the code prompt appears, but the attempt is **not** accepted while
the token stays on the reader. Lift it and present it again: the attempt now
succeeds.
`[ ] PASS / [ ] FAIL`

**A1b. Tap that is too short, optional.** Start an attempt, check the code, and
touch the reader with the PIV token only for a moment. If the proxy prints
`Approved`, the tap was long enough: repeat the test with a shorter one.
Expected: proxy prints `Tap again: [<host-alias>] code <XXXX-XXXX> (<reason>) -
lift the token, then hold it on the reader (<N>s left).`, usually with the
reason `card removed during exchange`. The client prints nothing and keeps
waiting. Tap again and hold the token: the same attempt succeeds. Note the
reason and the PC/SC number, above all on Windows, where they were not measured
yet.
`[ ] PASS / [ ] FAIL / [ ] SKIPPED`

**A2. Reject.** Wait until both screens show the same code, then type `r` +
Enter on the proxy console. Do not tap.
Expected: proxy prints `Rejected: [<host-alias>] code <XXXX-XXXX>.`; the client
prints `Pyloros: the request was rejected at the reader.`
and `Authentication failure`.
`[ ] PASS / [ ] FAIL`

**A3. Busy.** Start an attempt in terminal 1 and leave it waiting for a tap.
Start a second one in terminal 2.
Expected: proxy prints
`Busy: refused request from [<host-alias>] (reader reserved or in the 2 s pause).`;
terminal 2 shows **no** code prompt, only
`Pyloros: the reader is busy with another request. Try again.` and
`Authentication failure`. Terminal 1 keeps its prompt. Finish terminal 1 with a
tap or `r`. If you repeat terminal 2 within 5 seconds, the proxy may count the
refusal instead of printing a second `Busy` line (the next line shows
`(N suppressed)`); terminal 2 must still show the busy message without a code.
`[ ] PASS / [ ] FAIL`

**A4. Timeout.** Do not tap; wait about 15 seconds.
Expected: proxy prints `Expired: [<host-alias>] code <XXXX-XXXX>.`; the client
prints `Pyloros: no token was presented in time.` and `Authentication failure`.
`[ ] PASS / [ ] FAIL`

**A5. Proxy down.** Stop `serve-proxy` with `q` + Enter or Ctrl+C; it must
exit at once. Then run an attempt.
Expected: **no** code prompt; the client prints
`Pyloros: cannot reach the reader. Check that the reader service is running.`
and `Authentication failure`. Start `serve-proxy` again.
`[ ] PASS / [ ] FAIL`

**A6. Token that is not enrolled.** Use a token of your own of a supported kind
(it must be able to sign) that is not enrolled for `<user>`. A token that
cannot sign gives `Failed: [<host-alias>] code <XXXX-XXXX> (<reason>).`
(for example `(unsupported token)` or `(token returned an error)`) on the proxy
and `the reader could not get a signature from the token. Try again and hold the
token on the reader until the result appears.` on the client: correct behaviour,
but not this test. The parenthesized reason is a diagnostic
hint for the operator, not an authentication result.
With only one token, use the temporary account from
[One token only](#one-token-only) instead of `<user>`, or mark A6 `SKIPPED`.
Confirm the code, then tap it.
Expected: proxy prints `Approved: [<host-alias>] code <XXXX-XXXX>.` (the proxy
does not know the enrollments); the client prints
`Pyloros: this token is not enrolled for this account.` and
`Authentication failure`.
`[ ] PASS / [ ] FAIL`

## Part B — direct local mode (`pyloros-test`, about 3 minutes, reader on the Linux host)

**B1. Success.** `sudo pamtester pyloros-test <user> authenticate`.
Expected: `Pyloros: tap your token on the reader within 15s and hold it there until the result appears.`, tap, then
`pamtester: successfully authenticated`.
`[ ] PASS / [ ] FAIL`

**B2. Timeout.** Same command; do not tap.
Expected after 15 seconds: `Pyloros: no token was presented in time.` and
`Authentication failure`.
`[ ] PASS / [ ] FAIL`

**B3. Legacy UID binding without `allow_legacy_uid`.** No card is needed.
Create a temporary account `<uiduser>` with a password
(`sudo useradd <uiduser> && sudo passwd <uiduser>`), because the test stack
asks for the Unix password before the module runs. In the root shell, write a
synthetic legacy binding: 4 random bytes in
`/etc/security/pyloros/<uiduser>` (`root:root`, `0600`). Then run
`sudo pamtester pyloros-test <uiduser> authenticate` and type that password.
Expected: `Authentication failure` with **no** tap prompt; the auth log has
`Legacy Pyloros card UID binding requires the allow_legacy_uid option`.
Remove the file and the account afterwards.
`[ ] PASS / [ ] FAIL`

## Part C — supervised local mode (`pyloros-supervised-test`, about 3 minutes, reader on the Linux host)

**C1. Success.** Start the supervisor
(`sudo systemctl restart pyloros-deadline.service`, or in a terminal:
`sudo install -d -o root -g root -m 0700 /run/pyloros && sudo pylorosctl serve-deadline --socket /run/pyloros/reader.sock --timeout-ms 15000`),
then run `sudo pamtester pyloros-supervised-test <user> authenticate`.
Expected: `Pyloros: tap your token on the reader within 15s and hold it there until the result appears.`, tap, then
`pamtester: successfully authenticated`.
`[ ] PASS / [ ] FAIL`

**C2. Busy.** Start an attempt in terminal 1 and leave it waiting. Start a
second one in terminal 2.
Expected in terminal 2: no tap prompt, only
`Pyloros: the reader is busy with another request. Try again.` and
`Authentication failure`.
`[ ] PASS / [ ] FAIL`

**C3. Token that is not enrolled.** Use a token of your own that is not
enrolled for `<user>` (with only one token, use the temporary account from
[One token only](#one-token-only), or mark C3 `SKIPPED`). Run `sudo pamtester pyloros-supervised-test <user> authenticate`
and tap it after the prompt.
Expected: `Pyloros: the token was not accepted.` and `Authentication failure`
(not `the reader service is not working.`).
`[ ] PASS / [ ] FAIL`

## Part D — optional live services

Do this only with the root shell open, and restore the files right after.

**D1. `sudo`.** Add
`auth required /usr/local/lib/pyloros/pam_pyloros.so remote=/etc/pyloros/remote/remote.conf`
after the password line in `/etc/pam.d/sudo`, then run `sudo -k && sudo id` in
a new terminal.
Check all three:

1. the code prompt appears before the tap even though `sudo` sets
   `PAM_SILENT`; after the tap, `uid=0(root)`;
2. `sudo -k && sudo id` again, then type `r` on the proxy console: `sudo` is
   refused;
3. `sudo -k && sudo id` with a wrong password: no request appears on the
   proxy console.

This recipe is for Debian and Ubuntu; see the README before trying another
distribution. If you get locked out on WSL, open
`wsl -u root` from Windows and remove the line.
`[ ] PASS / [ ] FAIL / [ ] SKIPPED`

**D2. `ssh` keyboard-interactive.** Only with an OpenSSH 10.3 or newer server
(`sshd -V`); with an older server mark this SKIPPED, because the code is not
shown before the tap. With `KbdInteractiveAuthentication yes` and
`UsePAM yes` on a test `sshd` configuration, connect with
`ssh -o PreferredAuthentications=keyboard-interactive <user>@<host>`.
Expected: the code prompt appears before the tap; login succeeds after it.
`[ ] PASS / [ ] FAIL / [ ] SKIPPED`

## One token only

A6 and C3 need a token that is not enrolled for the tested account. With only
one token, create a temporary account enrolled with a throwaway key, and tap
your own token for that account:

```sh
sudo useradd <tmpuser> && sudo passwd <tmpuser>
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out throwaway.key
openssl pkey -in throwaway.key -pubout -out throwaway.pem
sudo pylorosctl enroll-key <tmpuser> piv-p256 throwaway.pem --offline
rm -f throwaway.key
```

Run A6 or C3 with `<tmpuser>` in place of `<user>` and type its password.
Afterwards: `sudo pylorosctl list-keys <tmpuser>`, then remove the binding
file `/etc/security/pyloros/<tmpuser>`, the account (`sudo userdel <tmpuser>`)
and `throwaway.pem`.

## Result

The README may describe as hardware-verified only the profiles and
configurations marked PASS here.

| Configuration | PIV P-256 | Mastercard CDA | Visa fDDA | Token not enrolled | Reject / busy / timeout / down |
| --- | --- | --- | --- | --- | --- |
| Remote mode (`pamtester`) | `[ ]` | `[ ]` | `[ ]` | `[ ]` | `[ ]` (+ fresh presentation `[ ]`) |
| Direct local mode (`pamtester`) | `[ ]` | `[ ]` | `[ ]` | — | timeout `[ ]` |
| Supervised local mode (`pamtester`) | `[ ]` | `[ ]` | `[ ]` | `[ ]` | busy `[ ]` |
| Optional: `sudo` | `[ ]` | `[ ]` | `[ ]` | — | — |
| Optional: `sshd` keyboard-interactive (OpenSSH ≥ 10.3) | `[ ]` | `[ ]` | `[ ]` | — | — |

- Tested commit: `<full master SHA>`
- Date: `<YYYY-MM-DD>`
