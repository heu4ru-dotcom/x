@echo off
echo [INFO] Starting CyberGuard-AI Web Interface...
cd /d "%~dp0.."
if exist .env (
    echo [INFO] Found .env file.
) else (
    echo [ERROR] .env file not found! Please copy .env.example to .env and configure it.
    pause
    exit /b 1
)

python ui/web/app.py
pause
