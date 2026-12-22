# Builds the Windows desktop release files (T8.D5): the app and its
# installer, into -OutDir:
#   lumarack-desktop_<version>_windows_amd64.exe
#   lumarack-desktop_<version>_windows_amd64_setup.exe
# Run from the repository root after `make web`. Used by release.yml,
# release-check.yml and `make desktop-installer`.
#
# Reproducible: CGO off, -trimpath, no build ID, the version from the tag;
# NSIS stores no file dates (SetDateSave off). The same commit, Go and NSIS
# give the same bytes, unsigned.
#
# -SignScript is the Authenticode slot (Decision 4): a script that signs the
# file it is given. When set, it signs the app before it goes into the
# installer, and makensis runs it on the uninstaller and the installer.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Version,
    [string]$OutDir = 'dist-desktop',
    [string]$Makensis = $(if ($env:MAKENSIS) { $env:MAKENSIS } else { 'makensis' }),
    [string]$SignScript = ''
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3

# Strict SemVer, as the release tag (without its v).
$semver = '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$'
if ($Version -notmatch $semver) {
    throw "version '$Version' is not MAJOR.MINOR.PATCH[-PRERELEASE]"
}
$quad = "$($Matches[1]).$($Matches[2]).$($Matches[3]).0"

$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
if (-not (Test-Path -LiteralPath (Join-Path $root 'web\build\index.html'))) {
    throw 'web/build/index.html is missing: build the frontend first (make web)'
}
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$out = (Resolve-Path $OutDir).Path
$exe = Join-Path $out "lumarack-desktop_${Version}_windows_amd64.exe"
$setup = Join-Path $out "lumarack-desktop_${Version}_windows_amd64_setup.exe"

$icon = Join-Path $root 'assets\logo\lumarack.ico'
# The icon and version resources the linker takes into the app; removed
# again so that no later build picks up this version.
$syso = Join-Path $root 'cmd\desktop\rsrc_windows_amd64.syso'
Push-Location $root
try {
    & go run ./tools/winres syso -version $Version -o $syso
    if ($LASTEXITCODE -ne 0) { throw "winres syso failed ($LASTEXITCODE)" }
    $env:GOOS = 'windows'
    $env:GOARCH = 'amd64'
    $env:CGO_ENABLED = '0'
    & go build -tags 'desktop,production' -trimpath `
        -ldflags "-H windowsgui -s -w -buildid= -X main.version=$Version" `
        -o $exe ./cmd/desktop
    if ($LASTEXITCODE -ne 0) { throw "go build failed ($LASTEXITCODE)" }
} finally {
    Remove-Item -LiteralPath $syso -Force -ErrorAction SilentlyContinue
    # go run below must build for this machine again.
    Remove-Item Env:GOOS, Env:GOARCH, Env:CGO_ENABLED -ErrorAction SilentlyContinue
    Pop-Location
}

$nsisArgs = @(
    '/V2', '/INPUTCHARSET', 'UTF8',
    "/DVERSION=$Version", "/DVERSION_QUAD=$quad",
    "/DEXE=$exe", "/DLICENSE=$(Join-Path $root 'LICENSE')", "/DOUTFILE=$setup", "/DICON=$icon"
)
# Only the pinned NSIS (install-nsis.ps1), so a local build matches CI.
$nsisVersion = (& $Makensis -VERSION | Out-String).Trim()
if ($nsisVersion -ne 'v3.13') {
    throw "makensis '$Makensis' is $nsisVersion, want v3.13: run install-nsis.ps1 and set MAKENSIS"
}
if ($SignScript) {
    $sign = (Resolve-Path -LiteralPath $SignScript).Path
    & $sign $exe
    if ($LASTEXITCODE -ne 0) { throw "signing $exe failed ($LASTEXITCODE)" }
    $nsisArgs += "/DSIGN_SCRIPT=$sign"
}
& $Makensis @nsisArgs (Join-Path $PSScriptRoot 'lumarack.nsi')
if ($LASTEXITCODE -ne 0) { throw "makensis failed ($LASTEXITCODE)" }

# A file without its icon never leaves this script.
Push-Location $root
try {
    & go run ./tools/winres check -app -version $Version $exe
    if ($LASTEXITCODE -ne 0) { throw "$exe lacks its icon or version ($LASTEXITCODE)" }
    & go run ./tools/winres check $setup
    if ($LASTEXITCODE -ne 0) { throw "$setup lacks its icon ($LASTEXITCODE)" }
} finally {
    Pop-Location
}
Get-Item -LiteralPath $exe, $setup | ForEach-Object {
    '{0}  {1}' -f (Get-FileHash -Algorithm SHA256 -LiteralPath $_.FullName).Hash.ToLowerInvariant(), $_.Name
}
