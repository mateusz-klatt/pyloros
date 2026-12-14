param(
    [Parameter(Mandatory = $true)]
    [string]$Executable,

    [Parameter(Mandatory = $true)]
    [string]$ExpectedVersion,

    [string]$ExpectedConfig = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Assert-Equal {
    param(
        [string]$Label,
        $Actual,
        $Expected
    )
    if ($Actual -ne $Expected) {
        throw "Mismatch for ${Label}: expected '$Expected', got '$Actual'"
    }
}

if (-not (Test-Path -LiteralPath $Executable -PathType Leaf)) {
    throw "Executable not found: $Executable"
}

$resolvedPath = (Resolve-Path -LiteralPath $Executable).Path

# 1. Verify Windows VS_VERSION_INFO via Win32 GetFileVersionInfoW (.NET wrapper)
$ver = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($resolvedPath)
Assert-Equal "ProductName"      $ver.ProductName      "Pyloros"
Assert-Equal "InternalName"     $ver.InternalName     "pylorosctl"
Assert-Equal "OriginalFilename" $ver.OriginalFilename "pylorosctl.exe"
Assert-Equal "CompanyName"      $ver.CompanyName      "Mateusz Klatt"
Assert-Equal "FileDescription"  $ver.FileDescription  "Pyloros contactless NFC authentication CLI"
Assert-Equal "LegalCopyright"   $ver.LegalCopyright   "Copyright 2026 Mateusz Klatt"
Assert-Equal "FileVersion"      $ver.FileVersion      $ExpectedVersion
Assert-Equal "ProductVersion"   $ver.ProductVersion   $ExpectedVersion

$expectedDebug = ($ExpectedConfig -eq "Debug")
Assert-Equal "IsDebug" $ver.IsDebug $expectedDebug

# 2. Verify Windows Shell can extract an application icon from the PE binary
Add-Type -AssemblyName System.Drawing
$extractedIcon = [System.Drawing.Icon]::ExtractAssociatedIcon($resolvedPath)
if ($null -eq $extractedIcon) {
    throw "ExtractAssociatedIcon returned null for $resolvedPath"
}
try {
    if ($extractedIcon.Width -le 0 -or $extractedIcon.Height -le 0) {
        throw "Extracted icon has invalid size $($extractedIcon.Width)x$($extractedIcon.Height)"
    }
} finally {
    $extractedIcon.Dispose()
}

# 3. Parse the PE .rsrc directory directly to verify RT_GROUP_ICON (#1), all 6 RT_ICON sizes, and RT_VERSION
[byte[]]$bytes = [System.IO.File]::ReadAllBytes($resolvedPath)

function Read-UInt16([int]$off) { [System.BitConverter]::ToUInt16($bytes, $off) }
function Read-UInt32([int]$off) { [System.BitConverter]::ToUInt32($bytes, $off) }

if ($bytes.Length -lt 0x40 -or $bytes[0] -ne 0x4D -or $bytes[1] -ne 0x5A) {
    throw "Missing MZ signature in $resolvedPath"
}
$peOff = [int](Read-UInt32 0x3C)
if ($peOff + 24 -gt $bytes.Length -or
    $bytes[$peOff] -ne 0x50 -or $bytes[$peOff + 1] -ne 0x45 -or
    $bytes[$peOff + 2] -ne 0 -or $bytes[$peOff + 3] -ne 0) {
    throw "Missing PE signature in $resolvedPath"
}

$coffOff = $peOff + 4
$numSections = [int](Read-UInt16 ($coffOff + 2))
$optSize = [int](Read-UInt16 ($coffOff + 16))
$optOff = $coffOff + 20
$magic = Read-UInt16 $optOff
if ($magic -eq 0x20B) {
    $ddCountOff = $optOff + 108
    $ddOff = $optOff + 112
} elseif ($magic -eq 0x10B) {
    $ddCountOff = $optOff + 92
    $ddOff = $optOff + 96
} else {
    throw ("Unsupported PE optional header magic: 0x{0:X}" -f $magic)
}

$numRva = Read-UInt32 $ddCountOff
if ($numRva -lt 3) {
    throw "PE binary has no resource data directory"
}
# IMAGE_DIRECTORY_ENTRY_RESOURCE = index 2 (offset +16)
$rsrcRva = Read-UInt32 ($ddOff + 16)
$rsrcSize = Read-UInt32 ($ddOff + 20)
if ($rsrcRva -eq 0 -or $rsrcSize -eq 0) {
    throw "PE resource data directory is empty"
}

$sections = @()
$secTableOff = $optOff + $optSize
for ($i = 0; $i -lt $numSections; $i++) {
    $sOff = $secTableOff + $i * 40
    $sections += [PSCustomObject]@{
        VirtualSize    = Read-UInt32 ($sOff + 8)
        VirtualAddress = Read-UInt32 ($sOff + 12)
        SizeOfRawData  = Read-UInt32 ($sOff + 16)
        PointerToRaw   = Read-UInt32 ($sOff + 20)
    }
}

function Convert-RvaToOffset([uint32]$rva) {
    foreach ($sec in $sections) {
        $span = [Math]::Max($sec.VirtualSize, $sec.SizeOfRawData)
        if ($rva -ge $sec.VirtualAddress -and $rva -lt ($sec.VirtualAddress + $span)) {
            $delta = [int]($rva - $sec.VirtualAddress)
            if ($delta -lt $sec.SizeOfRawData) {
                return [int]$sec.PointerToRaw + $delta
            }
        }
    }
    throw ("Unmapped PE RVA: 0x{0:X}" -f $rva)
}

$rsrcBase = Convert-RvaToOffset $rsrcRva

function Get-ResourceDirectoryEntries([int]$dirOff) {
    $namedCount = [int](Read-UInt16 ($dirOff + 12))
    $idCount = [int](Read-UInt16 ($dirOff + 14))
    $total = $namedCount + $idCount
    $entries = @()
    for ($i = 0; $i -lt $total; $i++) {
        $eOff = $dirOff + 16 + $i * 8
        $nameOrId = Read-UInt32 $eOff
        $dataOff = Read-UInt32 ($eOff + 4)
        $isNamed = (($nameOrId -band 0x80000000) -ne 0)
        $isDir = (($dataOff -band 0x80000000) -ne 0)
        $entries += [PSCustomObject]@{
            IsNamed = $isNamed
            Id      = [uint32]($nameOrId -band 0x7FFFFFFF)
            IsDir   = $isDir
            Offset  = [int]($dataOff -band 0x7FFFFFFF)
        }
    }
    return $entries
}

function Get-ResourceLeafData([int]$langDirOff) {
    $langs = @(Get-ResourceDirectoryEntries $langDirOff)
    if ($langs.Count -eq 0 -or $langs[0].IsDir) {
        throw "Expected resource data leaf under language directory"
    }
    $entryOff = $rsrcBase + $langs[0].Offset
    $dataRva = Read-UInt32 $entryOff
    $dataSize = [int](Read-UInt32 ($entryOff + 4))
    $fileOff = Convert-RvaToOffset $dataRva
    if ($fileOff + $dataSize -gt $bytes.Length) {
        throw "Resource data exceeds file bounds"
    }
    $slice = New-Object byte[] $dataSize
    [System.Array]::Copy($bytes, $fileOff, $slice, 0, $dataSize)
    return $slice
}

$typeEntries = @(Get-ResourceDirectoryEntries $rsrcBase)
$rtIconType      = $typeEntries | Where-Object { -not $_.IsNamed -and $_.Id -eq 3 }  | Select-Object -First 1
$rtGroupIconType = $typeEntries | Where-Object { -not $_.IsNamed -and $_.Id -eq 14 } | Select-Object -First 1
$rtVersionType   = $typeEntries | Where-Object { -not $_.IsNamed -and $_.Id -eq 16 } | Select-Object -First 1

if ($null -eq $rtVersionType -or -not $rtVersionType.IsDir) {
    throw "Missing RT_VERSION resource in $resolvedPath"
}
if ($null -eq $rtGroupIconType -or -not $rtGroupIconType.IsDir) {
    throw "Missing RT_GROUP_ICON resource in $resolvedPath"
}
if ($null -eq $rtIconType -or -not $rtIconType.IsDir) {
    throw "Missing RT_ICON resources in $resolvedPath"
}

# Verify primary icon group has lowest integer ordinal ID = 1 (IDI_PYLOROS_ICON)
$groupIds = @(Get-ResourceDirectoryEntries ($rsrcBase + $rtGroupIconType.Offset))
$primaryGroup = $groupIds | Where-Object { -not $_.IsNamed -and $_.Id -eq 1 } | Select-Object -First 1
if ($null -eq $primaryGroup -or -not $primaryGroup.IsDir) {
    throw "Expected primary RT_GROUP_ICON ordinal ID 1 in $resolvedPath"
}

$groupBytes = Get-ResourceLeafData ($rsrcBase + $primaryGroup.Offset)
if ($groupBytes.Length -lt 6) {
    throw "Truncated GRPICONDIR resource"
}
$idReserved = [System.BitConverter]::ToUInt16($groupBytes, 0)
$idType     = [System.BitConverter]::ToUInt16($groupBytes, 2)
$idCount    = [int]([System.BitConverter]::ToUInt16($groupBytes, 4))
Assert-Equal "GRPICONDIR.idReserved" $idReserved 0
Assert-Equal "GRPICONDIR.idType"     $idType     1
Assert-Equal "GRPICONDIR.idCount"    $idCount    6

$iconEntries = @(Get-ResourceDirectoryEntries ($rsrcBase + $rtIconType.Offset))
$iconById = @{}
foreach ($ie in $iconEntries) {
    if (-not $ie.IsNamed -and $ie.IsDir) {
        $iconById[[int]$ie.Id] = Get-ResourceLeafData ($rsrcBase + $ie.Offset)
    }
}

$foundSizes = @()
for ($i = 0; $i -lt $idCount; $i++) {
    $eOff = 6 + $i * 14
    $w = if ($groupBytes[$eOff] -eq 0) { 256 } else { [int]$groupBytes[$eOff] }
    $h = if ($groupBytes[$eOff + 1] -eq 0) { 256 } else { [int]$groupBytes[$eOff + 1] }
    $dwBytes = [int]([System.BitConverter]::ToUInt32($groupBytes, $eOff + 8))
    $nId = [int]([System.BitConverter]::ToUInt16($groupBytes, $eOff + 12))

    Assert-Equal "Icon square dimensions ($nId)" $w $h
    if (-not $iconById.ContainsKey($nId)) {
        throw "RT_GROUP_ICON references missing RT_ICON #$nId"
    }
    $iconData = $iconById[$nId]
    Assert-Equal "RT_ICON #$nId byte size" $iconData.Length $dwBytes

    if ($w -eq 256) {
        # 256x256 icon should be PNG-encoded inside ICO
        if ($iconData.Length -lt 8 -or
            $iconData[0] -ne 0x89 -or $iconData[1] -ne 0x50 -or
            $iconData[2] -ne 0x4E -or $iconData[3] -ne 0x47) {
            throw "Expected PNG signature for 256x256 RT_ICON #$nId"
        }
    } else {
        # 16..64 icons should be 32-bit DIBs starting with BITMAPINFOHEADER (biSize == 40)
        $biSize = [System.BitConverter]::ToUInt32($iconData, 0)
        Assert-Equal "RT_ICON #$nId (${w}x${h}) biSize" $biSize 40
    }
    $foundSizes += $w
}

$sortedSizes = ($foundSizes | Sort-Object) -join ","
Assert-Equal "Embedded icon sizes" $sortedSizes "16,24,32,48,64,256"

Write-Output "Verified Windows icon ($sortedSizes px) and version ($ExpectedVersion, IsDebug=$expectedDebug) in $resolvedPath"
