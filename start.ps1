# Inicia o CIS localmente (Windows PowerShell). O frontend React já compilado fica em frontend\dist.
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
if (-not (Test-Path .venv)) { python -m venv .venv }
.\.venv\Scripts\python.exe -m pip install -q -r requirements.txt
if (-not (Test-Path frontend\dist\index.html) -and (Get-Command npm -ErrorAction SilentlyContinue)) {
  Push-Location frontend; npm ci --ignore-scripts --no-audit --no-fund; npm run build; Pop-Location
}
.\.venv\Scripts\python.exe -m uvicorn cis.api:app --app-dir backend --host 127.0.0.1 --port 8000
