@echo off
rem Run the setup again: change the wallet key, the Base endpoint or the devices.
setlocal
cd /d "%~dp0"
"%~dp0python\python.exe" "%~dp0app\gourdes_start.py" setup
echo.
pause
