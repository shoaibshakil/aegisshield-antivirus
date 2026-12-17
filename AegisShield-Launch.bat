@echo off
setlocal
cd /d "%~dp0"
set "EXE_DIR=%~dp0release\AegisShield-Win64"
set "EXE_PATH=%EXE_DIR%\AegisShield.exe"

if not exist "%EXE_PATH%" (
    echo [!] AegisShield.exe not found at: %EXE_PATH%
    echo [*] Please run "npm run build:exe" to compile the standalone binary.
    pause
    exit /b 1
)

:: Register Defender exclusions + Controlled Folder Access trust cleanly if elevated as Administrator
net session >nul 2>&1
if %errorLevel% equ 0 (
    powershell -NoProfile -WindowStyle Hidden -Command "Add-MpPreference -ExclusionProcess 'AegisShield.exe' -ErrorAction SilentlyContinue; Add-MpPreference -ExclusionProcess '%EXE_PATH%' -ErrorAction SilentlyContinue; Add-MpPreference -ExclusionPath '%~dp0', '%EXE_DIR%', '%~dp0data' -ErrorAction SilentlyContinue; Add-MpPreference -ControlledFolderAccessAllowedApplications '%EXE_PATH%' -ErrorAction SilentlyContinue"
)

echo [*] Launching AegisShield Antivirus Windows Edition...
start "" "%EXE_PATH%"
exit /b 0
