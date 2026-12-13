# Sobe o CIS para o GitHub. Uso: powershell -ExecutionPolicy Bypass -File scripts\push.ps1 "mensagem do commit"
param([string]$msg = "chore: atualização do CIS")
$ErrorActionPreference = "Stop"
Set-Location (Split-Path $PSScriptRoot -Parent)

# 1) Primeira vez: configure o remoto (ignora erro se já existe)
git remote get-url origin 2>$null | Out-Null
if ($LASTEXITCODE -ne 0) {
  git remote add origin https://github.com/ViniciusKanh/CIS-CODE_INSPECTOR_SECURITY.git
}

git add -A
git commit -m "$msg"
git branch -M main
git push -u origin main
Write-Host "`nPronto. As actions (tests, showcase, release EXE, deploy Vercel) rodam automaticamente." -ForegroundColor Green
