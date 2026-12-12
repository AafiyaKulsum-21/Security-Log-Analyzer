@echo off
rem Stop the local report server that start.bat started.
setlocal
set PORT=8765

set FOUND=0
for /f "tokens=5" %%p in ('netstat -ano ^| findstr ":%PORT% " ^| findstr "LISTENING"') do (
    echo Stopping the report server, process %%p ...
    taskkill /f /pid %%p >nul 2>&1
    set FOUND=1
)

if "%FOUND%"=="0" echo No report server was running on port %PORT%.
echo Done.
ping -n 3 127.0.0.1 >nul
