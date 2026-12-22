@echo off
cd /d "%~dp0frontend"
where npm >nul 2>nul
if errorlevel 1 (
  echo Node.js and npm are not installed or not on PATH.
  echo Install Node.js LTS from https://nodejs.org/ and reopen this window.
  pause
  exit /b 1
)
if not exist node_modules npm install
npm run dev
pause
