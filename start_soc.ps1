# One-command launcher for PRJ_223: Centralised AI-Powered SOC for Power Sector
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Root

if (-not (Test-Path "database\soc.db") -or -not (Test-Path "saved_models\iec61850_ptp_random_forest.joblib")) {
    Write-Host "[GRID-SOC] Initializing ML models and SQLite database..." -ForegroundColor Yellow
    python scripts/init_project_assets.py
}

if (-not (Test-Path "frontend\dist\index.html")) {
    Write-Host "[GRID-SOC] Building React frontend bundle..." -ForegroundColor Yellow
    npm --prefix frontend run build
}

Write-Host "[GRID-SOC] Starting FastAPI + React SOC Server on http://127.0.0.1:8000 ..." -ForegroundColor Red
python -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000



powershell -NoProfile -ExecutionPolicy Bypass -File ".\start_soc.ps1"



powershell -NoProfile -ExecutionPolicy Bypass -File ".\start_soc.ps1"
