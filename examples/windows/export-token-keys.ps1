<#
.SYNOPSIS
    Exports a token public key on Windows (PIV P-256, Mastercard CDA / Walletmor, or Visa fDDA).
.DESCRIPTION
    Calls `pylorosctl.exe piv export-key` or `pylorosctl.exe emv export-key --print-kind` against
    a locally attached Windows PC/SC contactless reader, writes the PEM public key as UTF-8 (no BOM),
    and prints the exact `sudo pylorosctl enroll-key` command to run on the remote Linux host.
#>
[CmdletBinding()]
param(
    [string]$Pylorosctl = '.\pylorosctl.exe',
    [ValidateSet('piv', 'emv')]
    [string]$Mode = 'emv',
    [string]$OutDir = '.\exported-keys',
    [string]$OutName = '',
    [string]$Reader = '',
    [string]$LinuxUser = 'alice',
    [switch]$AddToExisting
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not (Test-Path -LiteralPath $Pylorosctl)) {
    throw "pylorosctl executable not found: $Pylorosctl"
}
$resolvedExe = (Resolve-Path -LiteralPath $Pylorosctl).Path

New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
$resolvedOutDir = (Resolve-Path -LiteralPath $OutDir).Path

$cliArgs = if ($Mode -eq 'piv') {
    @('piv', 'export-key')
} else {
    @('emv', 'export-key', '--print-kind')
}
if (-not [string]::IsNullOrWhiteSpace($Reader)) {
    $cliArgs += @('--reader', $Reader)
}

Write-Host "Hold your token on the Windows PC/SC contactless reader (mode: $Mode) ..."

$stdoutFile = [System.IO.Path]::GetTempFileName()
$stderrFile = [System.IO.Path]::GetTempFileName()
try {
    $proc = Start-Process -FilePath $resolvedExe -ArgumentList $cliArgs -NoNewWindow -Wait -PassThru `
        -RedirectStandardOutput $stdoutFile -RedirectStandardError $stderrFile
    $stdoutText = [System.IO.File]::ReadAllText($stdoutFile)
    $stderrText = [System.IO.File]::ReadAllText($stderrFile)
    if ($proc.ExitCode -ne 0) {
        throw "pylorosctl $Mode export-key failed (exit $($proc.ExitCode)): $($stderrText.Trim())"
    }
} finally {
    Remove-Item -LiteralPath $stdoutFile, $stderrFile -Force -ErrorAction SilentlyContinue
}

if (-not [string]::IsNullOrWhiteSpace($stderrText)) {
    Write-Host $stderrText.Trim()
}

$credentialKind = 'piv-p256'
if ($Mode -eq 'emv') {
    if ($stderrText -match 'EMV credential kind:\s*(emv-mastercard-cda|emv-visa-fdda)') {
        $credentialKind = $Matches[1]
    } else {
        throw "Could not determine EMV credential kind from stderr output."
    }
}

$fileName = if ([string]::IsNullOrWhiteSpace($OutName)) {
    "${credentialKind}.pem"
} else {
    $OutName
}
$outPath = Join-Path $resolvedOutDir $fileName
$encoding = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText($outPath, ($stdoutText -replace "`r`n", "`n"), $encoding)

$addFlag = if ($AddToExisting) { ' --add' } else { '' }
Write-Host ''
Write-Host "Public key exported: $outPath"
Write-Host "Credential kind    : $credentialKind"
Write-Host ''
Write-Host "Copy $fileName to the Linux host and enroll it offline:"
Write-Host "  sudo pylorosctl enroll-key $LinuxUser $credentialKind $fileName$addFlag --offline"
