<#
.SYNOPSIS
    Bootstraps a private mTLS 1.3 PKI and proxy/client configs on Windows using native pylorosctl.exe pki.
.DESCRIPTION
    Creates an EC P-256 private CA, a server certificate with exact DNS SAN, a client certificate
    with clientAuth EKU, tightens NTFS ACLs on private keys, writes UTF-8 (no BOM) proxy.conf
    and remote.conf templates, and validates proxy.conf offline with `pylorosctl serve-proxy --check-config`.
    Requires zero WSL and zero external openssl CLI.
#>
[CmdletBinding()]
param(
    [string]$Pylorosctl = '.\pylorosctl.exe',
    [string]$OutDir = "$env:ProgramData\Pyloros",
    [string]$ServerDns = 'reader.home.internal',
    [string]$ListenHost = '127.0.0.1',
    [ValidateRange(1, 65535)]
    [int]$ListenPort = 8443,
    [string]$ClientName = 'workstation.home.internal',
    [string]$RemoteConfigLinuxDir = '/etc/pyloros/remote',
    [ValidateRange(1, 3650)]
    [int]$CaDays = 1825,
    [ValidateRange(1, 3650)]
    [int]$LeafDays = 365,
    [switch]$Force
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Invoke-Pylorosctl {
    param([string[]]$Arguments)
    $prevPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = & $Pylorosctl @Arguments 2>&1
        $exitCode = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevPreference
    }
    if ($exitCode -ne 0) {
        throw "pylorosctl failed (exit $exitCode): $($output -join [Environment]::NewLine)"
    }
    return $output
}

function Set-PrivateKeyAcl {
    param([string]$Path)
    # Build a brand-new protected DACL from scratch using locale-independent SIDs
    # (current user + LocalSystem S-1-5-18). This atomically removes BOTH inherited ACEs
    # and any stale explicit grants left on a pre-existing file under -Force.
    $currentSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
    $systemSid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-18')
    $acl = New-Object System.Security.AccessControl.FileSecurity
    $acl.SetAccessRuleProtection($true, $false)
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
        $currentSid,
        [System.Security.AccessControl.FileSystemRights]::FullControl,
        [System.Security.AccessControl.AccessControlType]::Allow
    )))
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
        $systemSid,
        [System.Security.AccessControl.FileSystemRights]::FullControl,
        [System.Security.AccessControl.AccessControlType]::Allow
    )))
    if ($null -ne [System.IO.File].GetMethod('SetAccessControl')) {
        [System.IO.File]::SetAccessControl($Path, $acl)
    } else {
        $fileInfo = New-Object System.IO.FileInfo($Path)
        [System.IO.FileSystemAclExtensions]::SetAccessControl($fileInfo, $acl)
    }
}

function Set-PrivateDirectoryAcl {
    param([string]$Path)
    # Lock the PKI staging directory with a fresh protected DACL before any key material is written.
    $currentSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
    $systemSid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-18')
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    $inherit = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor
               [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
    $prop = [System.Security.AccessControl.PropagationFlags]::None
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
        $currentSid,
        [System.Security.AccessControl.FileSystemRights]::FullControl,
        $inherit,
        $prop,
        [System.Security.AccessControl.AccessControlType]::Allow
    )))
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
        $systemSid,
        [System.Security.AccessControl.FileSystemRights]::FullControl,
        $inherit,
        $prop,
        [System.Security.AccessControl.AccessControlType]::Allow
    )))
    if ($null -ne [System.IO.Directory].GetMethod('SetAccessControl')) {
        [System.IO.Directory]::SetAccessControl($Path, $acl)
    } else {
        $dirInfo = New-Object System.IO.DirectoryInfo($Path)
        [System.IO.FileSystemAclExtensions]::SetAccessControl($dirInfo, $acl)
    }
}

function Write-Utf8NoBom {
    param(
        [string]$Path,
        [string]$Content,
        [switch]$Overwrite
    )
    if (-not $Overwrite -and (Test-Path -LiteralPath $Path)) {
        throw "Refusing to overwrite existing file without -Force: $Path"
    }
    $encoding = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Content, $encoding)
}

if (-not (Test-Path -LiteralPath $Pylorosctl)) {
    throw "pylorosctl executable not found: $Pylorosctl"
}

$resolvedExe = (Resolve-Path -LiteralPath $Pylorosctl).Path
$Pylorosctl = $resolvedExe

New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
$resolvedOutDir = (Resolve-Path -LiteralPath $OutDir).Path
$pkiDir = Join-Path $resolvedOutDir 'pki'
$proxyConf = Join-Path $resolvedOutDir 'proxy.conf'
$remoteConf = Join-Path $resolvedOutDir 'remote.conf'

if (-not $Force) {
    foreach ($existing in @($proxyConf, $remoteConf)) {
        if (Test-Path -LiteralPath $existing) {
            throw "Refusing to overwrite existing config without -Force: $existing"
        }
    }
}

$forceArgs = @()
if ($Force) {
    $forceArgs = @('--force')
}

$caCert = Join-Path $pkiDir 'ca.pem'
$caKey = Join-Path $pkiDir 'ca.key'
$serverCert = Join-Path $pkiDir 'server.pem'
$serverKey = Join-Path $pkiDir 'server.key'
$clientCert = Join-Path $pkiDir 'client.pem'
$clientKey = Join-Path $pkiDir 'client.key'

# Create and lock down the PKI directory before invoking pylorosctl so even an early error
# never leaves newly created private keys exposed under inherited parent ACLs.
New-Item -ItemType Directory -Path $pkiDir -Force | Out-Null
Set-PrivateDirectoryAcl -Path $pkiDir

try {
    Write-Host "1/4 Generating private EC P-256 CA in $pkiDir ..."
    Invoke-Pylorosctl (@('pki', 'init-ca', '--out-dir', $pkiDir, '--days', "$CaDays") + $forceArgs) | Out-Null

    Write-Host "2/4 Issuing server certificate for DNS SAN '$ServerDns' ..."
    Invoke-Pylorosctl (@(
        'pki', 'issue-server',
        '--ca-cert', $caCert,
        '--ca-key', $caKey,
        '--dns', $ServerDns,
        '--out-cert', $serverCert,
        '--out-key', $serverKey,
        '--days', "$LeafDays"
    ) + $forceArgs) | Out-Null

    Write-Host "3/4 Issuing client certificate for host '$ClientName' ..."
    Invoke-Pylorosctl (@(
        'pki', 'issue-client',
        '--ca-cert', $caCert,
        '--ca-key', $caKey,
        '--name', $ClientName,
        '--out-cert', $clientCert,
        '--out-key', $clientKey,
        '--days', "$LeafDays"
    ) + $forceArgs) | Out-Null

    $clientFingerprint = ((Invoke-Pylorosctl @('pki', 'fingerprint', $clientCert)) -join '').Trim()
    if ($clientFingerprint -notmatch '^[0-9a-f]{64}$') {
        throw "Unexpected client certificate SHA-256 fingerprint format: $clientFingerprint"
    }
} finally {
    foreach ($secretFile in @($caKey, $serverKey, $clientKey)) {
        if (Test-Path -LiteralPath $secretFile) {
            Set-PrivateKeyAcl -Path $secretFile
        }
    }
}

$proxyContent = @"
# Generated by examples/windows/init-pki.ps1
# Bind to loopback by default; switch listen_host to your private LAN or WireGuard/Tailscale
# address before serving remote Linux hosts. Never expose on the public internet.
listen_host = $ListenHost
listen_port = $ListenPort
expected_host_header = ${ServerDns}:${ListenPort}
ca_cert = $caCert
server_cert = $serverCert
server_key = $serverKey
allow_client = $clientFingerprint $ClientName
max_connections = 8
handshake_timeout_ms = 5000
request_timeout_ms = 15000
poll_slice_ms = 100
"@

$connectHostValue = if ($ListenHost -eq '127.0.0.1' -or $ListenHost -eq '0.0.0.0') {
    '192.0.2.10'
} else {
    $ListenHost
}
$linuxDir = $RemoteConfigLinuxDir.TrimEnd('/')

$remoteContent = @"
# Copy this file to ${linuxDir}/remote.conf on the remote Linux host (root:root, 0700 directory,
# 0600 files) together with ca.pem, client.pem, and client.key, kept separate from
# /etc/security/pyloros/<user> account bindings.
# Replace connect_host with the private LAN/VPN IP of this Windows reader host.
connect_host = $connectHostValue
port = $ListenPort
server_dns_name = $ServerDns
host_header = ${ServerDns}:${ListenPort}
ca_cert = ${linuxDir}/ca.pem
client_cert = ${linuxDir}/client.pem
client_key = ${linuxDir}/client.key
timeout_ms = 15000
"@

Write-Utf8NoBom -Path $proxyConf -Content ($proxyContent -replace "`r`n", "`n") -Overwrite:$Force
Write-Utf8NoBom -Path $remoteConf -Content ($remoteContent -replace "`r`n", "`n") -Overwrite:$Force

Write-Host "4/4 Validating $proxyConf offline ..."
$checkOutput = Invoke-Pylorosctl @('serve-proxy', '--config', $proxyConf, '--check-config')
Write-Host ($checkOutput -join [Environment]::NewLine)
Write-Host ''
Write-Host "Windows proxy config : $proxyConf"
Write-Host "Linux client template: $remoteConf"
Write-Host "Copy ONLY ca.pem, client.pem, client.key, and remote.conf to the Linux host."
Write-Host "Keep ca.key and server.key private on this Windows machine."
