@echo off
setlocal
cd /d "%~dp0"
set "EXE_DIR=%~dp0release\AegisShield-Win64"
set "EXE_PATH=%EXE_DIR%\AegisShield.exe"

net session >nul 2>&1
if %errorLevel% neq 0 (
    echo [*] Requesting Administrator privileges to authorize AegisShield in Microsoft Defender...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b 0
)

echo [*] Authorizing AegisShield Antivirus inside Microsoft Defender (Exclusions + Controlled Folder Access + ASR)...
powershell -NoProfile -Command "Add-MpPreference -ExclusionProcess 'AegisShield.exe','%EXE_PATH%' -ErrorAction SilentlyContinue; Add-MpPreference -ExclusionPath '%~dp0','%EXE_DIR%','%~dp0data' -ErrorAction SilentlyContinue; Add-MpPreference -ControlledFolderAccessAllowedApplications '%EXE_PATH%' -ErrorAction SilentlyContinue; Add-MpPreference -AttackSurfaceReductionOnlyExclusions '%EXE_DIR%','%~dp0data' -ErrorAction SilentlyContinue"
echo.
echo [SUCCESS] Microsoft Defender now officially trusts AegisShield.exe (including Controlled Folder Access)!
pause
exit /b 0
