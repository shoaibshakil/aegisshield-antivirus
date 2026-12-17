; AegisShield Smart NSIS Setup Extensions
; 1. Supports custom installation directory selection
; 2. Remembers previous installation directory cleanly on updates (preserving data/, Quarantine Vault, and configs)
; 3. Gives user an optional checkbox for Home Screen (Desktop) Shortcut & Windows Startup

!include "nsDialogs.nsh"
!include "LogicLib.nsh"

!ifndef BUILD_UNINSTALLER
  Var AegisOptionsDialog
  Var DesktopShortcutCheckbox
  Var AutoStartCheckbox
  Var DesktopShortcutState
  Var AutoStartState

  !macro preInit
    ; Default checkbox states
    StrCpy $DesktopShortcutState "1"
    StrCpy $AutoStartState "1"

    ; Smart Update Lookup: If user previously installed AegisShield (custom drive/folder), restore that exact InstallLocation
    ReadRegStr $0 HKCU "Software\AegisShield\Installer" "InstallLocation"
    ${If} $0 != ""
      ${If} ${FileExists} "$0\AegisShield.exe"
        StrCpy $INSTDIR "$0"
      ${EndIf}
    ${Else}
      ReadRegStr $0 HKLM "Software\AegisShield\Installer" "InstallLocation"
      ${If} $0 != ""
        ${If} ${FileExists} "$0\AegisShield.exe"
          StrCpy $INSTDIR "$0"
        ${EndIf}
      ${EndIf}
    ${EndIf}
  !macroend

  !macro customPageAfterChangeDir
    PageEx custom
      PageCallbacks aegisOptionsCreate aegisOptionsLeave
    PageExEnd

    Function aegisOptionsCreate
      ${If} ${isUpdated}
        Abort
      ${EndIf}
      nsDialogs::Create 1018
      Pop $AegisOptionsDialog
      ${If} $AegisOptionsDialog == error
        Abort
      ${EndIf}

      ${NSD_CreateLabel} 0 0 100% 20u "AegisShield Antivirus (Beta) - Choose Shortcut & Startup Options"
      Pop $0

      ${NSD_CreateLabel} 0 22u 100% 20u "Selected Folder: $INSTDIR"
      Pop $0

      ${NSD_CreateCheckbox} 0 50u 100% 14u "Create Desktop (Home Screen) shortcut icon"
      Pop $DesktopShortcutCheckbox
      ${NSD_Check} $DesktopShortcutCheckbox

      ${NSD_CreateCheckbox} 0 70u 100% 14u "Launch AegisShield silently on Windows Startup (Recommended)"
      Pop $AutoStartCheckbox
      ${NSD_Check} $AutoStartCheckbox

      ${NSD_CreateLabel} 0 100u 100% 34u "Smart Update Ready: Future beta updates will automatically detect this folder, upgrade files cleanly, and keep your Quarantine Vault and Settings safe."
      Pop $0

      nsDialogs::Show
    FunctionEnd

    Function aegisOptionsLeave
      ${NSD_GetState} $DesktopShortcutCheckbox $DesktopShortcutState
      ${NSD_GetState} $AutoStartCheckbox $AutoStartState
    FunctionEnd
  !macroend

  !macro customInstall
    ; Save canonical install path so future update installers target this exact directory automatically
    WriteRegStr SHELL_CONTEXT "Software\AegisShield\Installer" "InstallLocation" "$INSTDIR"
    WriteRegStr HKCU "Software\AegisShield\Installer" "InstallLocation" "$INSTDIR"

    ; Respect user choice for Home Screen (Desktop) shortcut
    ${If} $DesktopShortcutState == "0"
      Delete "$DESKTOP\${SHORTCUT_NAME}.lnk"
      Delete "$DESKTOP\AegisShield Antivirus.lnk"
    ${EndIf}

    ; Respect user choice for Windows Startup registration
    ${If} $AutoStartState == "1"
      WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "AegisShield Antivirus" '"$INSTDIR\AegisShield.exe" --hidden'
    ${EndIf}

    ; Ensure local data/ folder exists beside executable so Quarantine Vault & configs stay intact
    CreateDirectory "$INSTDIR\data"
  !macroend
!endif
