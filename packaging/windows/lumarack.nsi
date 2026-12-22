; Lumarack desktop installer (T8.D5, docs/tasks/T8.D5-installer.md).
;
; Per-user: installs into %LOCALAPPDATA%\Programs\Lumarack without admin
; rights, adds one Start-menu shortcut and an entry under Installed apps,
; and nothing else: no service, no autostart, no file association, no
; network access. The data directory %LOCALAPPDATA%\Lumarack belongs to the
; app; uninstalling keeps it unless the user ticks "Delete my data".
;
; Built by packaging/windows/build.ps1 with NSIS 3.13:
;   makensis /DVERSION=1.1.0 /DVERSION_QUAD=1.1.0.0 /DEXE=... /DLICENSE=...
;            /DOUTFILE=... /DICON=... [/DSIGN_SCRIPT=...] lumarack.nsi
; SIGN_SCRIPT is the Authenticode signing slot (Decision 4): when it is
; defined, makensis runs it on the uninstaller and the installer it writes.

Unicode true
ManifestDPIAware true
ManifestSupportedOS Win10
RequestExecutionLevel user
SetCompressor /SOLID lzma
; No build-machine timestamps in the installer, so the same inputs give the
; same bytes.
SetDateSave off
CRCCheck force
ShowInstDetails show
ShowUninstDetails show

!macro Require name
  !ifndef ${name}
    !error "${name} is not defined: build with packaging/windows/build.ps1"
  !endif
!macroend
!insertmacro Require VERSION
!insertmacro Require VERSION_QUAD
!insertmacro Require EXE
!insertmacro Require LICENSE
!insertmacro Require OUTFILE
!insertmacro Require ICON

!define APP "Lumarack"
!define APP_EXE "lumarack-desktop.exe"
!define UNINSTALLER "Uninstall Lumarack.exe"
!define UNINSTALL_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\Lumarack"
; WebView2 Evergreen runtime client ID (Microsoft's documented detection key).
!define WEBVIEW2_KEY "SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"
!define WEBVIEW2_URL "https://developer.microsoft.com/microsoft-edge/webview2/"

!ifdef SIGN_SCRIPT
  ; %1 is the file makensis has just written. Signing failure fails the build.
  !uninstfinalize 'powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "${SIGN_SCRIPT}" "%1"' = 0
  !finalize 'powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "${SIGN_SCRIPT}" "%1"' = 0
!endif

!include "MUI2.nsh"
!include "LogicLib.nsh"
!include "WinVer.nsh"
!include "x64.nsh"
!include "FileFunc.nsh"

Name "${APP}"
OutFile "${OUTFILE}"
InstallDir "$LOCALAPPDATA\Programs\${APP}"
; An earlier install's location wins, so an upgrade replaces it in place.
InstallDirRegKey HKCU "${UNINSTALL_KEY}" "InstallLocation"
BrandingText "${APP} ${VERSION}"

VIProductVersion "${VERSION_QUAD}"
VIFileVersion "${VERSION_QUAD}"
VIAddVersionKey "ProductName" "${APP}"
VIAddVersionKey "ProductVersion" "${VERSION}"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "FileDescription" "${APP} desktop installer"
VIAddVersionKey "CompanyName" "${APP}"
VIAddVersionKey "LegalCopyright" "AGPL-3.0-only"

!define MUI_ABORTWARNING
!define MUI_ICON "${ICON}"
!define MUI_UNICON "${ICON}"
!define MUI_FINISHPAGE_RUN "$INSTDIR\${APP_EXE}"
!define MUI_FINISHPAGE_RUN_TEXT "Start ${APP}"
!define MUI_UNCOMPONENTSPAGE_TEXT_TOP "Your hosts, credentials, backups and recordings stay in $LOCALAPPDATA\${APP} unless you tick the box below."

; AGPL needs no acceptance to use the program: a Next button, not "I Agree".
!define MUI_LICENSEPAGE_BUTTON "$(^NextBtn)"
!define MUI_LICENSEPAGE_TEXT_BOTTOM "${APP} is free software under the GNU AGPL 3.0. You do not have to accept this licence to use it."
!insertmacro MUI_PAGE_LICENSE "${LICENSE}"
!define MUI_DIRECTORYPAGE_TEXT_TOP "${APP} installs for you only. Choose a folder inside your user profile ($PROFILE), not in $LOCALAPPDATA\${APP}, which holds your data."
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_COMPONENTS
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "English"

; ---------------------------------------------------------------------------
; Shared checks

; The app is running when its exe cannot be opened for writing (Windows
; keeps a running image locked). Interactive: retry or cancel. Silent: fail
; with exit code 2.
!macro RequireAppClosed un
Function ${un}RequireAppClosed
  ${IfNot} ${FileExists} "$INSTDIR\${APP_EXE}"
    Return
  ${EndIf}
  retry:
  ClearErrors
  FileOpen $0 "$INSTDIR\${APP_EXE}" a
  ${If} ${Errors}
    MessageBox MB_RETRYCANCEL|MB_ICONEXCLAMATION "${APP} is running. Close it, then select Retry." /SD IDCANCEL IDRETRY retry
    SetErrorLevel 2
    Quit
  ${EndIf}
  FileClose $0
FunctionEnd
!macroend
!insertmacro RequireAppClosed ""
!insertmacro RequireAppClosed "un."

; Normalizes the path in $R0: GetFullPathNameW resolves "." and "..", and
; GetLongPathNameW expands 8.3 short names in the longest prefix that
; exists (the rest of an install path usually does not exist yet).
; Uses $R1-$R7.
Function NormalizePath
  System::Call 'kernel32::GetFullPathNameW(w R0, i ${NSIS_MAX_STRLEN}, w .R1, p 0) i .R2'
  ${If} $R2 > 0
  ${AndIf} $R2 < ${NSIS_MAX_STRLEN}
    StrCpy $R0 $R1
  ${EndIf}
  StrCpy $R3 $R0 ; prefix still to expand
  StrCpy $R4 ""  ; tail that does not exist
  ${Do}
    System::Call 'kernel32::GetLongPathNameW(w R3, w .R5, i ${NSIS_MAX_STRLEN}) i .R2'
    ${If} $R2 > 0
    ${AndIf} $R2 < ${NSIS_MAX_STRLEN}
      StrCpy $R0 "$R5$R4"
      Return
    ${EndIf}
    ${GetParent} $R3 $R6
    ${If} $R6 == ""
    ${OrIf} $R6 == $R3
      Return ; nothing exists: keep the full path
    ${EndIf}
    StrLen $R7 $R6
    StrCpy $R7 $R3 "" $R7 ; "\last component"
    StrCpy $R4 "$R7$R4"
    StrCpy $R3 $R6
  ${Loop}
FunctionEnd

; Sets $R9 to 1 when the normalized $R8 is strictly inside the normalized
; $R0 (case-insensitive, like the file system). Uses $R1-$R7.
Function PathInside
  StrCpy $R9 0
  Call NormalizePath
  StrCpy $R1 $R0
  StrLen $R2 $R1
  StrCpy $R3 $R8 $R2
  ${If} $R3 == $R1
    StrCpy $R4 $R8 1 $R2
    ${If} $R4 == "\"
      StrCpy $R9 1
    ${EndIf}
  ${EndIf}
FunctionEnd

; Sets $R9 to:
;   0 when $INSTDIR is a good place,
;   1 when it is the data directory or inside it: "Delete my data" would
;     then delete the program, and the program would sit in the app's
;     private data directory;
;   2 when it is outside the user's profile (and %LOCALAPPDATA%): a folder
;     such as C:\Lumarack may be writable by every local user, who could
;     then replace the program that opens this user's vault (T68).
Function CheckInstDir
  StrCpy $R0 $INSTDIR
  Call NormalizePath
  StrCpy $R8 $R0
  ; The data directory itself or anything below it.
  StrCpy $R0 "$LOCALAPPDATA\${APP}"
  Call NormalizePath
  ${If} $R8 == $R0
    StrCpy $R9 1
    Return
  ${EndIf}
  StrCpy $R0 "$LOCALAPPDATA\${APP}"
  Call PathInside
  ${If} $R9 == 1
    Return
  ${EndIf}
  StrCpy $R0 $PROFILE
  Call PathInside
  ${If} $R9 == 1
    StrCpy $R9 0
    Return
  ${EndIf}
  StrCpy $R0 $LOCALAPPDATA
  Call PathInside
  ${If} $R9 == 1
    StrCpy $R9 0
    Return
  ${EndIf}
  StrCpy $R9 2
FunctionEnd

; The directory page's Next stays disabled for such a directory.
Function .onVerifyInstDir
  Call CheckInstDir
  ${If} $R9 != 0
    Abort
  ${EndIf}
FunctionEnd

Function .onInit
  ${IfNot} ${AtLeastWin10}
    MessageBox MB_OK|MB_ICONSTOP "${APP} needs Windows 10 or 11." /SD IDOK
    SetErrorLevel 3
    Quit
  ${EndIf}
  ${IfNot} ${RunningX64}
    MessageBox MB_OK|MB_ICONSTOP "${APP} needs 64-bit Windows." /SD IDOK
    SetErrorLevel 3
    Quit
  ${EndIf}
  ; WebView2 Evergreen runtime: per-machine (a 32-bit installer reads the
  ; WOW6432Node view, as Microsoft documents) or per-user. Missing: stop
  ; with a clear message; the installer downloads nothing (Decision 3).
  ReadRegStr $0 HKLM "${WEBVIEW2_KEY}" "pv"
  ${If} $0 == ""
  ${OrIf} $0 == "0.0.0.0"
    ReadRegStr $0 HKCU "${WEBVIEW2_KEY}" "pv"
  ${EndIf}
  ${If} $0 == ""
  ${OrIf} $0 == "0.0.0.0"
    MessageBox MB_OK|MB_ICONSTOP "${APP} needs the Microsoft Edge WebView2 Runtime, which is not installed.$\r$\n$\r$\nInstall the Evergreen runtime from ${WEBVIEW2_URL} and run this installer again." /SD IDOK
    SetErrorLevel 4
    Quit
  ${EndIf}
FunctionEnd

; ---------------------------------------------------------------------------
; Install

Section "${APP}" SecApp
  SectionIn RO
  ; A silent install's /D= skips the directory page, so check again.
  Call CheckInstDir
  ${If} $R9 != 0
    MessageBox MB_OK|MB_ICONSTOP "Choose a folder inside $PROFILE and outside $LOCALAPPDATA\${APP}, which holds your data." /SD IDOK
    SetErrorLevel 5
    Quit
  ${EndIf}
  Call RequireAppClosed
  SetOutPath "$INSTDIR"
  File "/oname=${APP_EXE}" "${EXE}"
  File "/oname=LICENSE.txt" "${LICENSE}"
  WriteUninstaller "$INSTDIR\${UNINSTALLER}"

  ; One shortcut for the current user, no folder, no desktop icon.
  SetShellVarContext current
  CreateShortcut "$SMPROGRAMS\${APP}.lnk" "$INSTDIR\${APP_EXE}" "" "$INSTDIR\${APP_EXE}" 0

  WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayName" "${APP}"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "Publisher" "${APP}"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "URLInfoAbout" "https://github.com/lumarack/lumarack"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayIcon" "$INSTDIR\${APP_EXE},0"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "UninstallString" '"$INSTDIR\${UNINSTALLER}"'
  WriteRegStr HKCU "${UNINSTALL_KEY}" "QuietUninstallString" '"$INSTDIR\${UNINSTALLER}" /S'
  WriteRegDWORD HKCU "${UNINSTALL_KEY}" "NoModify" 1
  WriteRegDWORD HKCU "${UNINSTALL_KEY}" "NoRepair" 1
SectionEnd

; ---------------------------------------------------------------------------
; Uninstall

Function un.onInit
  Call un.RequireAppClosed
FunctionEnd

; Opt-in, unticked by default and never chosen by a silent uninstall. Runs
; before the program is removed, because the app itself deletes its data
; directory and Credential Manager key (--remove-data, Decision 5): it
; refuses links and a directory still in use, and knows the key's name.
Section /o "un.Delete my data (vault, hosts, backups, recordings)" SecUnData
  MessageBox MB_YESNO|MB_ICONEXCLAMATION|MB_DEFBUTTON2 "Delete $LOCALAPPDATA\${APP} and the ${APP} key in Windows Credential Manager?$\r$\n$\r$\nYour vault, hosts, backups and recordings on this computer are deleted for good. Encrypted backups you copied elsewhere are not touched." /SD IDNO IDYES delete
    DetailPrint "Kept $LOCALAPPDATA\${APP}."
    Goto done
  delete:
  DetailPrint "Deleting $LOCALAPPDATA\${APP}..."
  ExecWait '"$INSTDIR\${APP_EXE}" --remove-data' $0
  ${If} $0 != 0
    DetailPrint "Your data was not deleted completely. What is left is in $LOCALAPPDATA\${APP} or $LOCALAPPDATA\${APP}.removing-*; see Uninstalling in docs/INSTALL.md."
  ${EndIf}
  done:
SectionEnd

Section "un.${APP}" SecUnApp
  SectionIn RO
  ; Only the files this installer wrote; never a recursive delete, so a
  ; directory chosen by mistake (Documents, say) loses nothing else.
  Delete "$INSTDIR\${APP_EXE}"
  Delete "$INSTDIR\LICENSE.txt"
  Delete "$INSTDIR\${UNINSTALLER}"
  RMDir "$INSTDIR"

  SetShellVarContext current
  Delete "$SMPROGRAMS\${APP}.lnk"
  DeleteRegKey HKCU "${UNINSTALL_KEY}"
SectionEnd
