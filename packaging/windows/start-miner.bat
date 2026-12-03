@echo off
rem $GOURDES miner: first run asks for your mining wallet key and devices, then mines.
setlocal
cd /d "%~dp0"
title $GOURDES miner
if not exist "settings.json" (
  "%~dp0python\python.exe" "%~dp0app\gourdes_start.py" setup
  if errorlevel 1 goto :end
)
"%~dp0python\python.exe" "%~dp0app\gourdes_start.py" mine %*
:end
echo.
echo The miner has stopped. Press a key to close this window.
pause >nul
