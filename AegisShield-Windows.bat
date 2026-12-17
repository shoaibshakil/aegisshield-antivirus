@echo off
title AegisShield Antivirus - Windows Edition
cd /d "%~dp0"

echo ==============================================================================
echo  AegisShield Antivirus - Real Windows Protection Suite
echo ==============================================================================
echo Launching native Windows threat defense application...
echo.

:: 1. If compiled standalone EXE exists, launch it directly
if exist "%~dp0release\AegisShield-Win64\AegisShield.exe" (
    echo [INFO] Launching standalone Windows executable: AegisShield.exe...
    start "" "%~dp0release\AegisShield-Win64\AegisShield.exe"
    exit /b 0
)

:: 2. Otherwise run through npm desktop runner
where node >nul 2>nul
if %errorlevel% neq 0 (
    echo [ERROR] Node.js is required but was not found in PATH.
    echo Please install Node.js from https://nodejs.org or run the prebuilt AegisShield.exe
    pause
    exit /b 1
)

npm run desktop
if %errorlevel% neq 0 (
    echo [INFO] Falling back to local server mode...
    npm start
)
pause
