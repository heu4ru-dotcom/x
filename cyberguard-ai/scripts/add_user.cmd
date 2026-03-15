@echo off
setlocal
cd /d "%~dp0.."

if "%1"=="" (
    set /p "u=Enter Username: "
) else (
    set "u=%1"
)

if "%2"=="" (
    set /p "p=Enter Password: "
) else (
    set "p=%2"
)

echo Creating user %u%...
python scripts\bootstrap_admin.py --username "%u%" --password "%p%"
pause
endlocal
