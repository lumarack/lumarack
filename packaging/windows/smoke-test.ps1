# Installs, starts and uninstalls the desktop installer in a throwaway
# folder and checks what it leaves behind (T8.D5 acceptance). Used by
# release.yml and release-check.yml on windows-latest; runnable by hand.
#
#   smoke-test.ps1 -Setup <..._setup.exe> -Exe <..._windows_amd64.exe> -Version <v>
#                  [-TestDataRemoval]
#
# Checked:
#   - a silent per-user install puts exactly the released exe (same SHA-256),
#     LICENSE.txt and the uninstaller in the chosen folder, a Start-menu
#     shortcut and an Installed-apps entry under HKCU, and no service, Run
#     key or scheduled task;
#   - the installed app starts (with --data-dir in a throwaway folder, never
#     the real one) and logs the release version;
#   - uninstalling refuses while the app runs, then removes the program,
#     shortcut and entry, and keeps %LOCALAPPDATA%\Lumarack.
# -TestDataRemoval also checks the uninstaller's opt-in (--remove-data) on
# %LOCALAPPDATA%\Lumarack. It refuses to run when that folder exists
# already, so it can never delete real data; meant for CI runners.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Setup,
    [Parameter(Mandatory)][string]$Exe,
    [Parameter(Mandatory)][string]$Version,
    [switch]$TestDataRemoval
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3

function Assert([bool]$cond, [string]$msg) {
    if (-not $cond) { throw "smoke test: $msg" }
    Write-Host "ok: $msg"
}

function Invoke-Wait([string]$file, [string[]]$arguments) {
    $p = Start-Process -FilePath $file -ArgumentList $arguments -Wait -PassThru
    return $p.ExitCode
}

$Setup = (Resolve-Path -LiteralPath $Setup).Path
$Exe = (Resolve-Path -LiteralPath $Exe).Path
$dataDir = Join-Path $env:LOCALAPPDATA 'Lumarack'
$shortcut = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Lumarack.lnk'
$uninstallKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\Lumarack'

# The cleanup below removes the entry and shortcut, so never start over a
# real install.
Assert (-not (Test-Path -LiteralPath $uninstallKey)) 'Lumarack is not installed for this user already'
Assert (-not (Test-Path -LiteralPath $shortcut)) 'no Lumarack Start-menu shortcut exists already'
$createdDataDir = $false
if ($TestDataRemoval) {
    if (Test-Path -LiteralPath $dataDir) {
        throw "smoke test: $dataDir exists; -TestDataRemoval runs only where there is no real data"
    }
    New-Item -ItemType Directory -Path $dataDir | Out-Null
    Set-Content -LiteralPath (Join-Path $dataDir 'smoke-marker') -Value 'keep'
    $createdDataDir = $true
}
$dataBefore = if (Test-Path -LiteralPath $dataDir) {
    (Get-ChildItem -LiteralPath $dataDir -Force -Recurse | ForEach-Object { "$($_.FullName)|$($_.Length)|$($_.LastWriteTimeUtc.Ticks)" }) -join "`n"
} else { $null }

$work = Join-Path ([IO.Path]::GetTempPath()) ("lumarack-smoke-" + [guid]::NewGuid().ToString('N'))
$inst = Join-Path $work 'Program Files\Lumarack'
$testData = Join-Path $work 'data'
New-Item -ItemType Directory -Path $work | Out-Null
$app = $null
try {
    # Refused folders: outside the profile (may be writable by other local
    # users), and the data directory, also spelled with "..". Exit 5, and
    # nothing is created.
    $outside = Join-Path $env:SystemDrive ("lumarack-smoke-" + [guid]::NewGuid().ToString('N'))
    foreach ($bad in $outside, (Join-Path $dataDir 'app'), (Join-Path $env:LOCALAPPDATA 'x\..\Lumarack\app')) {
        $code = Invoke-Wait $Setup @('/S', "/D=$bad")
        Assert ($code -eq 5) "install into $bad is refused (exit $code)"
        Assert (-not (Test-Path -LiteralPath $bad)) "$bad was not created"
        Assert (-not (Test-Path -LiteralPath $uninstallKey)) 'no Installed-apps entry after a refused install'
    }

    # Install. /D= must come last and unquoted.
    $code = Invoke-Wait $Setup @('/S', "/D=$inst")
    Assert ($code -eq 0) "silent install exits 0 (got $code)"
    $installed = Join-Path $inst 'lumarack-desktop.exe'
    Assert ((Get-FileHash -LiteralPath $installed).Hash -eq (Get-FileHash -LiteralPath $Exe).Hash) 'the installed exe is the released exe'
    $files = @(Get-ChildItem -LiteralPath $inst -Force | ForEach-Object Name | Sort-Object)
    Assert (($files -join ',') -eq 'LICENSE.txt,lumarack-desktop.exe,Uninstall Lumarack.exe') "install folder holds only the app, licence and uninstaller ($($files -join ', '))"
    Assert (Test-Path -LiteralPath $shortcut) 'Start-menu shortcut created'
    # The installed app and uninstaller carry the icon that the shortcut and
    # the Installed-apps entry show.
    Push-Location (Join-Path $PSScriptRoot '..\..')
    try {
        & go run ./tools/winres check -app -version $Version $installed
        Assert ($LASTEXITCODE -eq 0) 'the installed app has its icon and version'
        & go run ./tools/winres check (Join-Path $inst 'Uninstall Lumarack.exe')
        Assert ($LASTEXITCODE -eq 0) 'the uninstaller has its icon'
    } finally {
        Pop-Location
    }
    $entry = Get-ItemProperty -LiteralPath $uninstallKey
    Assert ($entry.InstallLocation -eq $inst) 'Installed-apps entry points at the install folder'
    Assert ($entry.DisplayVersion -eq $Version) "Installed-apps entry shows version $Version"
    foreach ($run in 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run') {
        $hit = @((Get-ItemProperty -LiteralPath $run -ErrorAction SilentlyContinue).PSObject.Properties | Where-Object { "$($_.Value)" -like '*lumarack*' })
        Assert ($hit.Count -eq 0) "no autostart in $run"
    }
    Assert (@(Get-Service | Where-Object { $_.Name -like '*lumarack*' }).Count -eq 0) 'no service'
    Assert (@(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskName -like '*lumarack*' }).Count -eq 0) 'no scheduled task'

    # Start the installed app on a throwaway data directory.
    $app = Start-Process -FilePath $installed -ArgumentList @('--data-dir', "`"$testData`"") -PassThru
    $log = Join-Path $testData 'desktop.log'
    $deadline = (Get-Date).AddSeconds(60)
    while ((Get-Date) -lt $deadline -and -not ((Test-Path -LiteralPath $log) -and (Select-String -LiteralPath $log -SimpleMatch 'starting lumarack desktop' -Quiet))) {
        Start-Sleep -Milliseconds 500
    }
    Assert (Select-String -LiteralPath $log -SimpleMatch "version=$Version" -Quiet) "the app starts and logs version $Version"
    Start-Sleep -Seconds 2
    Assert (-not $app.HasExited) 'the app keeps running'

    # Uninstall in place (_?= keeps the uninstaller from copying itself to
    # %TEMP% and returning at once): refused while the app runs.
    $uninstaller = Join-Path $inst 'Uninstall Lumarack.exe'
    $code = Invoke-Wait $uninstaller @('/S', "_?=$inst")
    Assert ($code -eq 2) "uninstall refuses while the app runs (exit $code)"
    Assert (Test-Path -LiteralPath $installed) 'the app is still installed'

    Stop-Process -Id $app.Id -Force
    $app.WaitForExit()
    $app = $null
    $code = Invoke-Wait $uninstaller @('/S', "_?=$inst")
    Assert ($code -eq 0) "silent uninstall exits 0 (got $code)"
    Assert (-not (Test-Path -LiteralPath $installed)) 'the app is removed'
    Assert (-not (Test-Path -LiteralPath (Join-Path $inst 'LICENSE.txt'))) 'the licence is removed'
    Assert (-not (Test-Path -LiteralPath $shortcut)) 'the shortcut is removed'
    Assert (-not (Test-Path -LiteralPath $uninstallKey)) 'the Installed-apps entry is removed'
    Assert (Test-Path -LiteralPath (Join-Path $testData 'lumarack.db')) 'the throwaway data directory is kept'
    $dataAfter = if (Test-Path -LiteralPath $dataDir) {
        (Get-ChildItem -LiteralPath $dataDir -Force -Recurse | ForEach-Object { "$($_.FullName)|$($_.Length)|$($_.LastWriteTimeUtc.Ticks)" }) -join "`n"
    } else { $null }
    Assert ($dataAfter -eq $dataBefore) "$dataDir is unchanged"

    if ($TestDataRemoval) {
        # While the app (and its WebView) has the data directory open,
        # --remove-data deletes nothing. On failure the app shows a message
        # box, so a process still running after the wait counts as refused.
        $app = Start-Process -FilePath $Exe -PassThru
        $log = Join-Path $dataDir 'desktop.log'
        $deadline = (Get-Date).AddSeconds(60)
        while ((Get-Date) -lt $deadline -and -not ((Test-Path -LiteralPath $log) -and (Select-String -LiteralPath $log -SimpleMatch 'starting lumarack desktop' -Quiet))) {
            Start-Sleep -Milliseconds 500
        }
        Start-Sleep -Seconds 3
        Assert (-not $app.HasExited) 'the app runs on the default data directory'
        $remover = Start-Process -FilePath $Exe -ArgumentList '--remove-data' -PassThru
        if ($remover.WaitForExit(30000)) {
            Assert ($remover.ExitCode -ne 0) "--remove-data refuses while the app runs (exit $($remover.ExitCode))"
        } else {
            Stop-Process -Id $remover.Id -Force
            Write-Host 'ok: --remove-data refuses while the app runs (it is showing its error)'
        }
        Assert (Test-Path -LiteralPath (Join-Path $dataDir 'lumarack.db')) "$dataDir is intact while the app runs"
        Assert (@(Get-ChildItem -LiteralPath $env:LOCALAPPDATA -Filter 'Lumarack.removing-*' -Force).Count -eq 0) 'nothing was renamed for removal'
        Stop-Process -Id $app.Id -Force
        $app.WaitForExit()
        $app = $null
        # WebView2 lets go of the profile a moment after the app exits; a
        # refusal shows a message box, so wait with a timeout and retry.
        $code = $null
        for ($i = 0; $i -lt 5 -and $code -ne 0; $i++) {
            Start-Sleep -Seconds 3
            $remover = Start-Process -FilePath $Exe -ArgumentList '--remove-data' -PassThru
            if ($remover.WaitForExit(30000)) { $code = $remover.ExitCode } else { Stop-Process -Id $remover.Id -Force }
        }
        Assert ($code -eq 0) "--remove-data exits 0 once the app is closed (got $code)"
        Assert (-not (Test-Path -LiteralPath $dataDir)) "--remove-data deletes $dataDir"
        $createdDataDir = $false
    }
} finally {
    if ($app -and -not $app.HasExited) { Stop-Process -Id $app.Id -Force -ErrorAction SilentlyContinue }
    if (Test-Path -LiteralPath $uninstallKey) { Remove-Item -LiteralPath $uninstallKey -Recurse -Force }
    if (Test-Path -LiteralPath $shortcut) { Remove-Item -LiteralPath $shortcut -Force }
    if ($createdDataDir -and (Test-Path -LiteralPath (Join-Path $dataDir 'smoke-marker'))) {
        Remove-Item -LiteralPath $dataDir -Recurse -Force
    }
    # WebView2 may hold the throwaway profile for a moment after the app exits.
    for ($i = 0; $i -lt 10 -and (Test-Path -LiteralPath $work); $i++) {
        Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
        if (Test-Path -LiteralPath $work) { Start-Sleep -Seconds 1 }
    }
}
Write-Host 'smoke test passed'
