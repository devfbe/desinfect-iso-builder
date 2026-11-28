@echo off
rem Starts bitlocker-key.ps1 with admin rights (confirm the UAC prompt).
net session >nul 2>&1
if %errorlevel% neq 0 (
  powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  exit /b
)
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0bitlocker-key.ps1"
pause
