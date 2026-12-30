# Approve a local Linux test with a passkey

This standalone experiment for [Windows Hello](https://github.com/mateusz-klatt/pyloros/issues/175)
and [browser passkeys](https://github.com/mateusz-klatt/pyloros/issues/176)
runs a verifier in Linux and two WebAuthn ceremonies in the browser.
It grants no access. It does not call PAM, Tray, the reader proxy, the
SDKs or a release workflow. The account `demo` is a label in this example.
No operating system account is created.

## Try it on Windows and WSL

Use a private development machine with trusted local processes, a recent
Edge or Chrome and a test Windows account with Hello available. The lab
assumes WSL loopback forwarding works. No smart card or administrator
permissions are needed. From this directory in WSL, with Python 3.11+
(tested with 3.14), run the following.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python lab.py
```

1. Open the **exact URL printed in your terminal** in one Windows browser
   tab. Use the same tab throughout. The default total deadline is five
   minutes. To change it use `--timeout 120` (15–600 seconds).
2. Check the requesting host, service `pyloros-lab`, account `demo` and
   six digits against the terminal. If anything differs, decline.
3. Choose **Create test passkey**. Select Windows Hello on this device.
   Use only the system prompt for the PIN or biometrics. The lab requires
   a single-device platform credential. If only a synced provider is
   offered, cancel. A provider might store a key even if Linux rejects it.
4. Check the details again, choose **Approve with passkey** and select
   the exact `demo-…` name printed by this run. The two prompts are
   independent. Enrollment alone never reports success.
5. Check the terminal. Only `VERIFIED by Linux` with exit code 0 means the
   signature passed. Linux makes the final decision even if the browser
   loses the reply. Declining, expiry or cancellation ends the run.
   Use Ctrl+C if the browser closed. Start a new process for a new attempt.
6. Delete just this run's test passkey for `pyloros-lab.localhost` from
   [Windows Settings → Accounts → Passkeys](https://support.microsoft.com/en-us/accounts-billing/security/manage-your-saved-passkeys)
   or the provider where you created it. The lab forgets the public key
   when it exits. It cannot remove a key from the device.

If the page is unavailable, check that the process is still running and
that Windows can reach the WSL loopback port. If the browser lacks the
WebAuthn JSON methods, update the browser. Do not expose the server on
a LAN, forward it via a tunnel or change browser security settings.

## What this tests

- The listener binds to `127.0.0.1` on a random port. The trial uses the
  [loopback exception for secure contexts](https://www.w3.org/TR/secure-contexts/#localhost)
  with `http://pyloros-lab.localhost`. The RP ID has no port. The origin
  includes the exact port, and Linux checks it in HTTP and WebAuthn.
  This is a local variation on the [HTTPS research plan](https://github.com/mateusz-klatt/pyloros/pull/177).
  There is no TLS, remote client identity or protection from other local
  processes. Use only a disposable key. Any local process could initiate
  this self-enrollment. Never use it to authorize access to an account.
- The first same-origin start obtains a random in-memory session key.
  The comparison digits have no authorization role. The server serializes
  transitions, uses separate registration and assertion challenges and
  consumes the attempt on submission. Framing is disabled. Neither
  credential creation nor assertion starts until the user clicks.
- The fixed service and account use the [PYL-6 description format](../../docs/operation-binding.md).
  The lab derives independent WebAuthn and comparison values from the
  bound nonce, origin and local hostname. The code is a local cross-check.
  The remote TLS exporter, independently authenticated display and
  protocol 4 are outside this experiment.
- [Yubico python-fido2](https://developers.yubico.com/python-fido2/API_Documentation/_modules/fido2/server.html)
  verifies the registration and assertion. Linux checks the returned
  discoverable credential against the enrolled key and user handle.
  It requires ES256, user presence and verification (UP and UV), both
  backup flags clear (BE and BS), and an advancing counter unless both
  counters are zero. The server requests no attestation. Neither the
  browser's attachment hint nor those flags prove TPM protection or
  identify the exact verification method.

## Reproduce the checks

```sh
.venv/bin/python -B -m unittest -v test_lab
.venv/bin/python -m pip install playwright==1.66.1
.venv/bin/python -B test_browser.py
```

The optional browser test uses an isolated headless Chrome or Chromium
with a virtual CTAP2 authenticator. Set `PYLOROS_CHROME` to an installed
browser executable if needed, or install the Playwright browser with
`.venv/bin/python -m playwright install chromium`. The test checks explicit
approval, refusal before credential creation, comparison codes and a
reply that arrives after the browser countdown.
It does not exercise Windows Hello.

In one manual Edge trial on Windows 11 with the verifier in WSL, both
user steps completed and Linux verified one ES256 assertion with UP and
UV set and BE and BS clear. The measured byte counts were 32 for the
credential ID, 32 for the user handle, 37 for authenticator data, 147 for
client JSON and 72 for the signature. The measurements describe a single
trial. Offline operation, TPM attestation, native Win32, synchronized
passkeys and phone approval remain untested.
