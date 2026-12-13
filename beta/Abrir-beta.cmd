@echo off
setlocal
cd /d "%~dp0"
"runtime\python.exe" -B "beta\start.py"
if errorlevel 1 pause
