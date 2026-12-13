@echo off
setlocal
cd /d "%~dp0"
"runtime\python.exe" -B "beta\start.py" --self-test
if errorlevel 1 goto error
echo VALIDACION COMPLETADA
pause
exit /b 0
:error
echo VALIDACION INCOMPLETA
pause
exit /b 2
