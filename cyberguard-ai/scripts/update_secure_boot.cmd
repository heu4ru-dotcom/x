@echo off
set CG_SECURE_BOOT_ADMIN=1
python -c "from core.execution_signature import update_signature; update_signature()"
if %ERRORLEVEL% EQU 0 (
    echo [SUCCESS] Secure Boot signature updated.
) else (
    echo [ERROR] Failed to update Secure Boot signature.
)
pause
