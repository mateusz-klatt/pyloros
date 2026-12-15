# Native Windows Reader Proxy Deployment

Run `pylorosctl.exe serve-proxy` natively on Windows against a USB PC/SC contactless
reader (such as an ACS ACR1252U over WinSCard) while remote Linux hosts authenticate
over mTLS 1.3.

No WSL and no external `openssl` CLI are required: certificate generation uses the
built-in `pylorosctl.exe pki` subcommand directly.

## Prerequisites

- A signed or locally built `pylorosctl.exe` (`pylorosctl.exe --version`).
- A PC/SC contactless reader visible in `pylorosctl.exe readers` (ensure the Windows
  Smart Card service `SCardSvr` is running).
- Private LAN or VPN connectivity (e.g., WireGuard/Tailscale) between this Windows
  reader host and the remote Linux host. Never expose `serve-proxy` on the public internet.

## Step 1 — Bootstrap private mTLS 1.3 PKI and configs

Generate the private EC P-256 CA, server certificate, client certificate, protected NTFS
ACLs (current user + `SYSTEM`, inheritance disabled directly from key creation in
`pylorosctl.exe pki` and pre-applied on `pki\` by `init-pki.ps1` across both Windows
PowerShell 5.1 and PowerShell 7), and validated `proxy.conf` / `remote.conf` templates:

> **Note on file integrity checks on Windows:** `pylorosctl.exe pki` enforces protected NTFS
> ACLs when creating private keys. `serve-proxy`, `remote`, and `doctor` check every
> configuration, CA, certificate and private key file when they load it, the Windows
> counterpart of the POSIX checks. Each file is opened once, without following a reparse
> point in its final path component, and is refused if it is a reparse point, not a regular
> file, owned by an account other than the current user, `SYSTEM`, or `Administrators`, or has
> a null DACL or an ACE type other than allow and deny. Other accounts may read `proxy.conf`,
> `remote.conf`, `ca.pem` and the certificates, but must not hold write, append, delete,
> `WRITE_DAC`, or `WRITE_OWNER` rights on them. A private key additionally must not be readable
> by any other account. An `OWNER RIGHTS` entry (which Python's `tempfile.mkdtemp()` adds)
> counts as the owner and passes only when the owner does. Only the file is checked, not its
> parent directories: keep
> `%ProgramData%\Pyloros` writable only by `SYSTEM`, `Administrators`, and the proxy account.
> Run `pylorosctl.exe doctor` under the same Windows account that runs `serve-proxy`.
>
> **Migrating from 1.0.x:** files under `%ProgramData%` inherit read access for `Users`,
> which is fine for `proxy.conf`, `ca.pem` and `server.pem` but not for a key. `doctor` in
> 1.0.1 already warned about a readable key; it now fails. To tighten an existing key file,
> disable inheritance and grant access only to `SYSTEM`, `Administrators`, and the proxy
> account:
> `icacls "$env:ProgramData\Pyloros\pki\server.key" /inheritance:r /grant:r "*S-1-5-18:(F)" "*S-1-5-32-544:(F)" "${env:USERDOMAIN}\${env:USERNAME}:(F)"`.
> A file created by one account and loaded by another (for example created by an
> administrator's own account and read by a service account) is refused because of its owner
> or because the creator holds full control through the inherited `CREATOR OWNER` entry.
> Recreate it as the account that loads it, or repair it from an elevated prompt (`/setowner`
> needs one). An inherited entry cannot be removed directly, so first turn the inherited
> entries into explicit ones, then remove the account that `doctor` reports:
> `icacls "<file>" /setowner "*S-1-5-32-544"`,
> `icacls "<file>" /inheritance:d`, and
> `icacls "<file>" /remove:g "*<SID>"`. Then re-run `pylorosctl.exe doctor`.
>
> **Rotating a file:** write the new content to a temporary file in the same directory and
> rename it over the old one (as `pylorosctl.exe pki` does), never overwrite it in place.
> Pyloros opens these files without write sharing, so an in-place writer is refused while a
> file is being read, and a rename over it fails with access denied for those few
> milliseconds; retry the rename. A read also fails, with "is open for writing or locked by
> another process", while another program holds the file open for writing or locked.
>
> **Paths in the configuration must be ASCII** on every platform. On Windows keep the
> configuration and credentials under `%ProgramData%\Pyloros`, not under a user profile whose
> name contains non-ASCII characters.
>
> **Credential paths start with a drive letter.** In `remote.conf`, `ca_cert`, `client_cert` and
> `client_key` must look like `C:\ProgramData\Pyloros\ca.pem`. A UNC path (`\\server\share\...`)
> or a `\\?\` or `\\.\` path is rejected, in `proxy.conf` as well. A UNC path names a host
> straight from the configuration file, and Windows signs in to that host to open it. A drive
> letter you have mapped yourself still works.

```powershell
.\examples\windows\init-pki.ps1 `
    -Pylorosctl .\pylorosctl.exe `
    -OutDir "$env:ProgramData\Pyloros" `
    -ServerDns reader.home.internal `
    -ListenHost 192.0.2.10 `
    -ListenPort 8443 `
    -ClientName workstation.home.internal
```

By default `ListenHost` binds to loopback (`127.0.0.1`). Set `-ListenHost` to your
private LAN or VPN IPv4/IPv6 address when serving remote Linux hosts.

Copy **only** `ca.pem`, `client.pem`, `client.key`, and `remote.conf` to
`/etc/pyloros/remote/` on the remote Linux host (`root:root`, `0700` directory, `0600`
files), kept separate from `/etc/security/pyloros/<user>` account bindings. Keep `ca.key`
and `server.key` private on the Windows machine.

## Step 2 — Scope Windows Defender Firewall (Administrator)

Allow inbound TCP only from the specific Linux host IP or private VPN subnet on
Private/Domain profiles:

```powershell
.\examples\windows\install-firewall.ps1 -RemoteAddress 192.0.2.20 -Port 8443
```

Pass `-WhatIf` first to preview the rule without modifying firewall settings.

> **WireGuard / Tailscale adapters:** Windows often classifies VPN interfaces as the
> `Public` network profile by default. If your Linux host connects over a VPN adapter,
> switch that adapter's profile to `Private` first so the `-Profile Private,Domain` rule
> matches:
> `Set-NetConnectionProfile -InterfaceAlias "<adapter-name>" -NetworkCategory Private`.

## Step 3 — Export token public keys on Windows

Export public keys from each physical contactless token (YubiKey PIV slot `9E`,
Mastercard CDA / Walletmor, or Visa fDDA):

```powershell
# YubiKey PIV (P-256)
.\examples\windows\export-token-keys.ps1 -Pylorosctl .\pylorosctl.exe -Mode piv -LinuxUser alice

# Mastercard CDA / Walletmor or Visa fDDA (auto-detects credential kind)
.\examples\windows\export-token-keys.ps1 -Pylorosctl .\pylorosctl.exe -Mode emv -LinuxUser alice -AddToExisting

# Optional: pin a multi-word PC/SC reader name or pass an explicit EMV CA public key
.\examples\windows\export-token-keys.ps1 -Pylorosctl .\pylorosctl.exe -Mode emv -Reader 'ACS ACR1252 1S CL Reader PICC 0' -CaKey .\ca-pub.pem -LinuxUser alice
```

Copy the exported `.pem` public keys to the remote Linux host and enroll them with the
printed `sudo pylorosctl enroll-key ... --offline` commands.

## Step 4 — Validate with `doctor` and start the stateless reader proxy

```powershell
.\pylorosctl.exe doctor --proxy-config "$env:ProgramData\Pyloros\proxy.conf"
.\examples\windows\run-proxy.ps1 -Pylorosctl .\pylorosctl.exe -Config "$env:ProgramData\Pyloros\proxy.conf"
```

When a remote Linux host requests authentication, first check the proxy console to confirm
the authenticated host alias and matching TLS 1.3 comparison code (`XXXX-XXXX`) before
tapping:

- Tap your enrolled token to approve.
- Type `r` + Enter (or `reject`) to explicitly deny the active request (`HTTP 403`).
- Type `q` + Enter (or press `Ctrl+C`) to stop the proxy cleanly.

Verify end-to-end from the Linux host before touching any PAM service (run with `sudo`
when reading root-owned `0600` files under `/etc/pyloros/remote/`):

```bash
sudo pylorosctl doctor --remote-config /etc/pyloros/remote/remote.conf
sudo pylorosctl remote check-config --config /etc/pyloros/remote/remote.conf
sudo pylorosctl remote verify --config /etc/pyloros/remote/remote.conf --key piv-p256:piv-p256.pem
```

## Teardown

Remove the firewall rule (Administrator) and delete the staging folder:

```powershell
.\examples\windows\uninstall-firewall.ps1
Remove-Item -Recurse -Force "$env:ProgramData\Pyloros"
```
