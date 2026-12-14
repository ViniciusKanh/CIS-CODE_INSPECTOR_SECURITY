# Sobe o CIS para o GitHub. Uso: powershell -ExecutionPolicy Bypass -File scripts\push.ps1 "mensagem do commit"
# Faz pull --rebase antes do push, porque as actions (showcase) commitam de volta na main.
param([string]$msg = "chore: atualização do CIS")
$ErrorActionPreference = "Stop"
Set-Location (Split-Path $PSScriptRoot -Parent)

# 1) Primeira vez: configura o remoto (ignora se já existe)
git remote get-url origin 2>$null | Out-Null
if ($LASTEXITCODE -ne 0) {
  git remote add origin https://github.com/ViniciusKanh/CIS-CODE_INSPECTOR_SECURITY.git
}

git add -A
# Só faz commit se houver algo staged
git diff --cached --quiet
if ($LASTEXITCODE -ne 0) { git commit -m "$msg" }

git branch -M main
# Integra o que as actions commitaram antes de enviar
git pull --rebase origin main
git push -u origin main
Write-Host "`nPronto. As actions (tests, showcase, release EXE, deploy Vercel) rodam automaticamente." -ForegroundColor Green
