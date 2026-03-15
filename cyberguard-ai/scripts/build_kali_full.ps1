# =============================================================================
# build_kali_full.ps1  —  Build the full Kali Linux Docker image
# =============================================================================
# Usage:
#   .\scripts\build_kali_full.ps1
#
# Requirements:
#   - Docker Desktop running
#   - ~25 GB free disk space
#   - Stable internet connection
#   - Expect 20–40 min build time
# =============================================================================

$ErrorActionPreference = "Stop"

$PROJECT_ROOT = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$DOCKERFILE   = Join-Path $PROJECT_ROOT "runtimes\Dockerfile.kali.full"
$IMAGE_NAME   = "cyberguard-kali-full"

Write-Host ""
Write-Host "=============================================" -ForegroundColor Cyan
Write-Host "  CyberGuard-AI — Full Kali Image Builder"     -ForegroundColor Cyan
Write-Host "=============================================" -ForegroundColor Cyan
Write-Host ""

# --- Pre-flight checks ----
Write-Host "[1/3] Checking Docker availability..." -ForegroundColor Yellow
try {
    docker info | Out-Null
}
catch {
    Write-Host "ERROR: Docker is not running. Please start Docker Desktop first." -ForegroundColor Red
    exit 1
}
Write-Host "       Docker is running." -ForegroundColor Green

# --- Build ---
Write-Host ""
Write-Host "[2/3] Building image '$IMAGE_NAME' (this may take 20-40 minutes)..." -ForegroundColor Yellow
Write-Host "       Dockerfile: $DOCKERFILE" -ForegroundColor DarkGray
Write-Host ""

docker build `
    -f $DOCKERFILE `
    -t $IMAGE_NAME `
    $PROJECT_ROOT

if ($LASTEXITCODE -ne 0) {
    Write-Host ""
    Write-Host "ERROR: Docker build failed." -ForegroundColor Red
    exit 1
}

# --- Verify ---
Write-Host ""
Write-Host "[3/3] Verifying image..." -ForegroundColor Yellow
$imageSize = docker images $IMAGE_NAME --format "{{.Size}}"
Write-Host "       Image: $IMAGE_NAME" -ForegroundColor Green
Write-Host "       Size:  $imageSize" -ForegroundColor Green

Write-Host ""
Write-Host "=============================================" -ForegroundColor Cyan
Write-Host "  Build complete!  Run with:"                   -ForegroundColor Cyan
Write-Host "  docker run --rm -it $IMAGE_NAME bash"         -ForegroundColor White
Write-Host "=============================================" -ForegroundColor Cyan
Write-Host ""
