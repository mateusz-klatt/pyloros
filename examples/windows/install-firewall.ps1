<#
.SYNOPSIS
    Adds a scoped inbound Windows Defender Firewall rule for the Pyloros mTLS reader proxy.
.DESCRIPTION
    Restricts inbound TCP access to explicit trusted client IP addresses or private LAN/VPN subnets
    on Private and Domain firewall profiles. Refuses wildcard remote addresses (`Any`, `0.0.0.0/0`, `::/0`)
    unless `-AllowAnyRemoteAddress` is explicitly passed.
#>
#Requires -RunAsAdministrator
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $true)]
    [string[]]$RemoteAddress,
    [ValidateRange(1, 65535)]
    [int]$Port = 8443,
    [string]$RuleName = 'Pyloros-Reader-Proxy-8443',
    [switch]$AllowAnyRemoteAddress
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

foreach ($addr in $RemoteAddress) {
    $normalized = $addr.Trim()
    if ([string]::IsNullOrWhiteSpace($normalized)) {
        throw 'RemoteAddress entries must not be empty.'
    }
    if (-not $AllowAnyRemoteAddress -and $normalized -in @('Any', '*', '0.0.0.0/0', '::/0')) {
        throw "Refusing unrestricted RemoteAddress '$normalized'. Pass a specific private LAN/VPN client IP or subnet (or -AllowAnyRemoteAddress to override)."
    }
}

$existing = Get-NetFirewallRule -DisplayName $RuleName -ErrorAction SilentlyContinue
if ($null -ne $existing) {
    if ($PSCmdlet.ShouldProcess($RuleName, 'Replace existing inbound firewall rule')) {
        Remove-NetFirewallRule -DisplayName $RuleName
    }
}

if ($PSCmdlet.ShouldProcess("$RuleName (TCP/$Port from $($RemoteAddress -join ', '))", 'Create inbound firewall rule')) {
    New-NetFirewallRule `
        -DisplayName $RuleName `
        -Description 'Allow authorized remote Pyloros PAM hosts to reach pylorosctl serve-proxy over mTLS 1.3.' `
        -Direction Inbound `
        -Action Allow `
        -Protocol TCP `
        -LocalPort $Port `
        -RemoteAddress $RemoteAddress `
        -Profile Private,Domain | Out-Null
    Write-Host "Installed Windows Firewall rule '$RuleName' for TCP/$Port from $($RemoteAddress -join ', ') (Private, Domain)."
}
