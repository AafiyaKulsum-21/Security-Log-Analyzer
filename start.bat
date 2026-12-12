@echo off
rem Start the local report server and open the report in your browser.
setlocal
cd /d "%~dp0"
set PORT=8765
set URL=http://127.0.0.1:%PORT%/report.html

where python >nul 2>&1
if errorlevel 1 (
    echo Python was not found. Install Python 3.10 or newer and try again.
    pause
    exit /b 1
)

rem Build the report once, so there is always a page to open.
if not exist "output\report.html" (
    echo Building the sample report. This takes a few seconds...
    python main.py --demo
    if errorlevel 1 (
        echo Could not build the report. Read the message above.
        pause
        exit /b 1
    )
)

rem Start the server only when nothing is listening on the port already.
netstat -ano | findstr ":%PORT% " | findstr "LISTENING" >nul
if errorlevel 1 (
    echo Starting the report server on port %PORT% ...
    start "Log Analyzer web server" /min python -m http.server %PORT% --bind 127.0.0.1 --directory output
    ping -n 3 127.0.0.1 >nul
) else (
    echo The server is already running on port %PORT%.
)

start "" "%URL%"
echo.
echo Report opened in your browser: %URL%
echo Run stop.bat to stop the server.
ping -n 3 127.0.0.1 >nul
