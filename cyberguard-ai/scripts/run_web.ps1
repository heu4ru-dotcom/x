Write-Host "[INFO] Starting CyberGuard-AI Web Interface..." -ForegroundColor Cyan
Set-Location "$PSScriptRoot\.."

if (-not (Test-Path ".env")) {
    Write-Error ".env file not found! Please copy .env.example to .env and configure it."
    exit 1
}

python ui/web/app.py
