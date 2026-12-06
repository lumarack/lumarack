# Authenticode signing slot (T8.D5 Decision 4): signs one file with Azure
# Artifact Signing (formerly Trusted Signing) through signtool and the
# Artifact Signing dlib. OFF by default: release.yml calls it only in the
# desktop-signed job, which runs only when the repository variable
# WINDOWS_SIGNING is `azure`. build.ps1 runs it on the app, and makensis on
# the uninstaller and the installer.
#
#   sign.ps1 <file>
#
# Needs, from the workflow: an `az login` session for the signing identity
# (OIDC federation, no secret), and the environment variables
#   ARTIFACT_SIGNING_ENDPOINT  e.g. https://weu.codesigning.azure.net/
#   ARTIFACT_SIGNING_ACCOUNT   the Artifact Signing account name
#   ARTIFACT_SIGNING_PROFILE   the certificate profile name
#
# The dlib is a new dependency: before turning signing on, pin its NuGet
# package below ($ClientVersion and its SHA-256, from a download checked by
# hand). Until then this script refuses to run, so signing fails closed.
[CmdletBinding()]
param(
    [Parameter(Mandatory, Position = 0)][string]$File
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
Set-StrictMode -Version 3

$ClientPackage = 'Microsoft.ArtifactSigning.Client'
$ClientVersion = ''  # for example 1.0.128; pin when signing is turned on
$ClientSha256 = ''   # SHA-256 of the .nupkg for $ClientVersion
$TimestampUrl = 'http://timestamp.acs.microsoft.com'

if (-not $ClientVersion -or $ClientSha256 -notmatch '^[0-9a-f]{64}$') {
    throw "sign.ps1: pin $ClientPackage (version and SHA-256) before turning signing on; see docs/tasks/T8.D5-installer.md"
}
foreach ($name in 'ARTIFACT_SIGNING_ENDPOINT', 'ARTIFACT_SIGNING_ACCOUNT', 'ARTIFACT_SIGNING_PROFILE') {
    if (-not [Environment]::GetEnvironmentVariable($name)) { throw "sign.ps1: $name is not set" }
}
if ($env:ARTIFACT_SIGNING_ENDPOINT -notmatch '^https://[a-z0-9]+\.codesigning\.azure\.net/?$') {
    throw 'sign.ps1: ARTIFACT_SIGNING_ENDPOINT is not an Artifact Signing endpoint'
}
$File = (Resolve-Path -LiteralPath $File).Path

# The dlib, once per job, checked against the pinned hash every time.
$cache = Join-Path $(if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }) 'lumarack-signing'
$nupkg = Join-Path $cache "$ClientPackage.$ClientVersion.nupkg"
$unpacked = Join-Path $cache "$ClientPackage.$ClientVersion"
New-Item -ItemType Directory -Force -Path $cache | Out-Null
if (-not (Test-Path -LiteralPath $nupkg)) {
    Invoke-WebRequest -UseBasicParsing -OutFile $nupkg `
        -Uri "https://www.nuget.org/api/v2/package/$ClientPackage/$ClientVersion"
}
$got = (Get-FileHash -Algorithm SHA256 -LiteralPath $nupkg).Hash.ToLowerInvariant()
if ($got -ne $ClientSha256) {
    Remove-Item -LiteralPath $nupkg -Force
    throw "sign.ps1: $ClientPackage $ClientVersion has SHA-256 $got, want $ClientSha256"
}
if (-not (Test-Path -LiteralPath $unpacked)) {
    Expand-Archive -LiteralPath $nupkg -DestinationPath $unpacked
}
$dlib = Join-Path $unpacked 'bin\x64\Azure.CodeSigning.Dlib.dll'
if (-not (Test-Path -LiteralPath $dlib)) { throw "sign.ps1: $dlib not found in the package" }

$metadata = Join-Path $cache 'metadata.json'
@{
    Endpoint               = $env:ARTIFACT_SIGNING_ENDPOINT
    CodeSigningAccountName = $env:ARTIFACT_SIGNING_ACCOUNT
    CertificateProfileName = $env:ARTIFACT_SIGNING_PROFILE
    # Only the az login session of this job; no environment or managed
    # identity credential is tried.
    ExcludeCredentials     = @('EnvironmentCredential', 'ManagedIdentityCredential', 'WorkloadIdentityCredential',
        'SharedTokenCacheCredential', 'VisualStudioCredential', 'VisualStudioCodeCredential',
        'AzurePowerShellCredential', 'AzureDeveloperCliCredential', 'InteractiveBrowserCredential')
} | ConvertTo-Json | Set-Content -LiteralPath $metadata -Encoding utf8

# The newest x64 signtool of the Windows SDK on the runner.
$signtool = Get-ChildItem -Path "${env:ProgramFiles(x86)}\Windows Kits\10\bin\10.*\x64\signtool.exe" |
    Sort-Object { [version]$_.Directory.Parent.Name } | Select-Object -Last 1
if (-not $signtool) { throw 'sign.ps1: signtool.exe not found' }

& $signtool.FullName sign /fd SHA256 /tr $TimestampUrl /td SHA256 /dlib $dlib /dmdf $metadata $File
if ($LASTEXITCODE -ne 0) { throw "sign.ps1: signing $File failed ($LASTEXITCODE)" }
& $signtool.FullName verify /pa $File
if ($LASTEXITCODE -ne 0) { throw "sign.ps1: the signature on $File does not verify ($LASTEXITCODE)" }
exit 0
