<#
.SYNOPSIS
    Removes the Windows Defender Firewall rule created by install-firewall.ps1.
#>
#Requires -RunAsAdministrator
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$RuleName = 'Pyloros-Reader-Proxy-8443'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$existing = Get-NetFirewallRule -DisplayName $RuleName -ErrorAction SilentlyContinue
if ($null -eq $existing) {
    Write-Host "Windows Firewall rule '$RuleName' is not present."
    return
}

if ($PSCmdlet.ShouldProcess($RuleName, 'Remove inbound firewall rule')) {
    Remove-NetFirewallRule -DisplayName $RuleName
    Write-Host "Removed Windows Firewall rule '$RuleName'."
}
