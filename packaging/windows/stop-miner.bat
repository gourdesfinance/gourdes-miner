@echo off
rem Asks a running miner to stop cleanly (it checks for the STOP file several times a second).
cd /d "%~dp0"
echo stop requested by stop-miner.bat> "STOP"
echo STOP file written. The miner window will stop within a few seconds.
ping -n 5 127.0.0.1 >nul
