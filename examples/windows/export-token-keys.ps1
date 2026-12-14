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
    [string]$CaKey = '',
    [string]$LinuxUser = 'alice',
    [switch]$AddToExisting
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Format-WindowsCommandLineArgument {
    param([AllowEmptyString()][string]$Value)
    if ($Value.Length -eq 0) {
        return '""'
    }
    if ($Value -notmatch '[\s"]') {
        return $Value
    }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('"')
    $backslashes = 0
    for ($i = 0; $i -lt $Value.Length; $i++) {
        $ch = $Value[$i]
        if ($ch -eq '\') {
            $backslashes++
        } elseif ($ch -eq '"') {
            if ($backslashes -gt 0) {
                [void]$sb.Append('\', $backslashes * 2)
                $backslashes = 0
            }
            [void]$sb.Append('\"')
        } else {
            if ($backslashes -gt 0) {
                [void]$sb.Append('\', $backslashes)
                $backslashes = 0
            }
            [void]$sb.Append($ch)
        }
    }
    if ($backslashes -gt 0) {
        [void]$sb.Append('\', $backslashes * 2)
    }
    [void]$sb.Append('"')
    return $sb.ToString()
}

if (-not (Test-Path -LiteralPath $Pylorosctl)) {
    throw "pylorosctl executable not found: $Pylorosctl"
}
$resolvedExe = (Resolve-Path -LiteralPath $Pylorosctl).Path

New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
$resolvedOutDir = (Resolve-Path -LiteralPath $OutDir).Path

$cliArgs = if ($Mode -eq 'piv') {
    if (-not [string]::IsNullOrWhiteSpace($CaKey)) {
        throw "-CaKey is only supported with -Mode emv."
    }
    @('piv', 'export-key')
} else {
    $argsList = @('emv', 'export-key', '--print-kind')
    if (-not [string]::IsNullOrWhiteSpace($CaKey)) {
        if (-not (Test-Path -LiteralPath $CaKey)) {
            throw "CA public key file not found: $CaKey"
        }
        $resolvedCaKey = (Resolve-Path -LiteralPath $CaKey).Path
        $argsList += @('--ca-key', $resolvedCaKey)
    }
    $argsList
}
if (-not [string]::IsNullOrWhiteSpace($Reader)) {
    $cliArgs += @('--reader', $Reader)
}

Write-Host "Hold your token on the Windows PC/SC contactless reader (mode: $Mode) ..."

$stdoutFile = [System.IO.Path]::GetTempFileName()
$stderrFile = [System.IO.Path]::GetTempFileName()
$quotedArgs = ($cliArgs | ForEach-Object { Format-WindowsCommandLineArgument $_ }) -join ' '
try {
    $proc = Start-Process -FilePath $resolvedExe -ArgumentList $quotedArgs -NoNewWindow -Wait -PassThru `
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
