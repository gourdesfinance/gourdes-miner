@echo off
rem $GOURDES miner test run: same as start-miner.bat, but sends nothing (prints the solutions it finds).
setlocal
cd /d "%~dp0"
title $GOURDES miner (test run, sends nothing)
if not exist "settings.json" (
  "%~dp0python\python.exe" "%~dp0app\gourdes_start.py" setup
  if errorlevel 1 goto :end
)
"%~dp0python\python.exe" "%~dp0app\gourdes_start.py" test %*
:end
echo.
echo The test run has stopped. Press a key to close this window.
pause >nul
