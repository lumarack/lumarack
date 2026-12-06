# Downloads NSIS, checks it against the pinned SHA-256 and unpacks it
# (T8.D5 Decision 2). NSIS publishes no checksums, so the hash below was
# taken when the version was approved, from two different SourceForge
# mirrors that gave the same bytes. Bump the version and the hash together,
# by hand: Dependabot does not see them.
#
#   install-nsis.ps1 -Destination <dir>   # prints the path of makensis.exe
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Destination
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
Set-StrictMode -Version 3

$Version = '3.13'
$Sha256 = 'ba63dffc4410ee89193e1cb5a41989991bd77c61068da17e3156d136b7b0b3d8'
$Url = "https://downloads.sourceforge.net/project/nsis/NSIS%203/$Version/nsis-$Version.zip"

New-Item -ItemType Directory -Force -Path $Destination | Out-Null
$zip = Join-Path $Destination "nsis-$Version.zip"
$tries = 0
while ($true) {
    $tries++
    # curl.exe (part of Windows 10 and later), not Invoke-WebRequest:
    # SourceForge answers PowerShell's browser-like user agent with an HTML
    # download page instead of the file.
    & "$env:SystemRoot\System32\curl.exe" --fail --silent --show-error --location --max-redirs 10 `
        --proto '=https' --output $zip $Url
    if ($LASTEXITCODE -eq 0) { break }
    # SourceForge mirrors fail now and then; the hash check below is what
    # makes any mirror acceptable.
    if ($tries -ge 3) { throw "downloading nsis-$Version.zip failed (curl exit $LASTEXITCODE)" }
    Start-Sleep -Seconds (5 * $tries)
}
$magic = [IO.File]::ReadAllBytes($zip)[0..1]
if ($magic[0] -ne 0x50 -or $magic[1] -ne 0x4B) {
    Remove-Item -LiteralPath $zip -Force
    throw "the download of nsis-$Version.zip is not a zip archive (an HTML page from SourceForge?)"
}
$got = (Get-FileHash -Algorithm SHA256 -LiteralPath $zip).Hash.ToLowerInvariant()
if ($got -ne $Sha256) {
    Remove-Item -LiteralPath $zip -Force
    throw "nsis-$Version.zip has SHA-256 $got, want $Sha256"
}
Expand-Archive -LiteralPath $zip -DestinationPath $Destination -Force
$makensis = Join-Path $Destination "nsis-$Version\makensis.exe"
$reported = (& $makensis -VERSION | Out-String).Trim()
if ($reported -ne "v$Version") {
    throw "makensis reports '$reported', want v$Version"
}
$makensis
