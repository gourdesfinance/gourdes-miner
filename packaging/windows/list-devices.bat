@echo off
rem Lists the OpenCL devices and measures their speed for 10 seconds each. Sends nothing.
setlocal
cd /d "%~dp0"
"%~dp0python\python.exe" "%~dp0app\gourdes_start.py" list
echo.
echo Measuring speed (10 seconds per device) ...
"%~dp0python\python.exe" "%~dp0app\gourdes_start.py" bench --devices gpus
echo.
pause
