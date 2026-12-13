#!/usr/bin/env sh
# Inicia o CIS localmente (Linux/macOS). O frontend React já compilado fica em frontend/dist.
set -eu
cd "$(dirname "$0")"
[ -d .venv ] || python3 -m venv .venv
. .venv/bin/activate
python -m pip install -q -r requirements.txt
if [ ! -f frontend/dist/index.html ] && command -v npm >/dev/null 2>&1; then
  (cd frontend && npm ci --ignore-scripts --no-audit --no-fund && npm run build)
fi
exec python -m uvicorn cis.api:app --app-dir backend --host 127.0.0.1 --port 8000
