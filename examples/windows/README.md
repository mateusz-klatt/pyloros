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

Generate the private EC P-256 CA, server certificate, client certificate, tightened NTFS
ACLs (`icacls`) on private keys, and validated `proxy.conf` / `remote.conf` templates:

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

Copy **only** `ca.pem`, `client.pem`, `client.key`, and `remote.conf` to `/etc/pyloros/`
on the remote Linux host (`0644` for certificates, `0600` for `client.key`, `0640` for
`remote.conf`). Keep `ca.key` and `server.key` private on the Windows machine.

## Step 2 — Scope Windows Defender Firewall (Administrator)

Allow inbound TCP only from the specific Linux host IP or private VPN subnet on
Private/Domain profiles:

```powershell
.\examples\windows\install-firewall.ps1 -RemoteAddress 192.0.2.20 -Port 8443
```

Pass `-WhatIf` first to preview the rule without modifying firewall settings.

## Step 3 — Export token public keys on Windows

Export public keys from each physical contactless token (YubiKey PIV slot `9E`,
Mastercard CDA / Walletmor, or Visa fDDA):

```powershell
# YubiKey PIV (P-256)
.\examples\windows\export-token-keys.ps1 -Pylorosctl .\pylorosctl.exe -Mode piv -LinuxUser alice

# Mastercard CDA / Walletmor or Visa fDDA (auto-detects credential kind)
.\examples\windows\export-token-keys.ps1 -Pylorosctl .\pylorosctl.exe -Mode emv -LinuxUser alice -AddToExisting
```

Copy the exported `.pem` public keys to the remote Linux host and enroll them with the
printed `sudo pylorosctl enroll-key ... --offline` commands.

## Step 4 — Validate with `doctor` and start the stateless reader proxy

```powershell
.\pylorosctl.exe doctor --proxy-config "$env:ProgramData\Pyloros\proxy.conf"
.\examples\windows\run-proxy.ps1 -Pylorosctl .\pylorosctl.exe -Config "$env:ProgramData\Pyloros\proxy.conf"
```

When a remote Linux host requests authentication, the proxy console displays the
authenticated host alias and a TLS 1.3 comparison code (`XXXX-XXXX`) matching the
remote terminal:

- Tap your enrolled token to approve.
- Type `r` + Enter (or `reject`) to explicitly deny the active request (`HTTP 403`).
- Type `q` + Enter (or press `Ctrl+C`) to stop the proxy cleanly.

Verify end-to-end from the Linux host before touching any PAM service:

```bash
pylorosctl remote check-config --config /etc/pyloros/remote.conf
pylorosctl remote verify --config /etc/pyloros/remote.conf --key piv-p256:piv-p256.pem
```

## Teardown

Remove the firewall rule (Administrator) and delete the staging folder:

```powershell
.\examples\windows\uninstall-firewall.ps1
Remove-Item -Recurse -Force "$env:ProgramData\Pyloros"
```
