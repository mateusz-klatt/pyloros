<#
.SYNOPSIS
    Validates proxy.conf offline and starts the stateless Pyloros mTLS 1.3 reader proxy on Windows.
#>
[CmdletBinding()]
param(
    [string]$Pylorosctl = '.\pylorosctl.exe',
    [string]$Config = "$env:ProgramData\Pyloros\proxy.conf",
    [string]$Reader = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not (Test-Path -LiteralPath $Pylorosctl)) {
    throw "pylorosctl executable not found: $Pylorosctl"
}
if (-not (Test-Path -LiteralPath $Config)) {
    throw "Proxy configuration not found: $Config"
}

$resolvedExe = (Resolve-Path -LiteralPath $Pylorosctl).Path
$resolvedConfig = (Resolve-Path -LiteralPath $Config).Path

$baseArgs = @('serve-proxy', '--config', $resolvedConfig)
if (-not [string]::IsNullOrWhiteSpace($Reader)) {
    $baseArgs += @('--reader', $Reader)
}

& $resolvedExe @($baseArgs + '--check-config')
if ($LASTEXITCODE -ne 0) {
    throw "Proxy configuration validation failed (exit $LASTEXITCODE)."
}

Write-Host "Starting Pyloros reader proxy using $resolvedConfig (Ctrl+C to stop) ..."
& $resolvedExe @baseArgs
exit $LASTEXITCODE
