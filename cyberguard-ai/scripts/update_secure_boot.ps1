$env:CG_SECURE_BOOT_ADMIN = "1"
try {
    python -c "from core.execution_signature import update_signature; update_signature()"
    if ($LASTEXITCODE -eq 0) {
        Write-Host "[SUCCESS] Secure Boot signature updated." -ForegroundColor Green
    } else {
        Write-Host "[ERROR] Failed to update Secure Boot signature (Exit Code: $LASTEXITCODE)." -ForegroundColor Red
    }
} catch {
    Write-Host "[FATAL] Unexpected error: $_" -ForegroundColor Red
}
pause
