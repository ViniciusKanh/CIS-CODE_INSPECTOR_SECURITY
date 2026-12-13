"""Ponto de entrada serverless da Vercel para a API do CIS (ASGI/FastAPI).

A Vercel detecta arquivos em ``api/`` como funções. Este módulo coloca ``backend`` no
caminho de importação e reexpõe o app FastAPI. As rotas de ``/api/*`` são servidas aqui
(via rewrite no vercel.json); o frontend estático sai de ``frontend/dist``.

IMPORTANTE: as auditorias (workers, varreduras longas) NÃO rodam em serverless — use o
app desktop (EXE) para isso. Defina na Vercel: CIS_SECRET_KEY, CIS_ADMIN_EMAIL/PASSWORD,
TURSO_DATABASE_URL, TURSO_AUTH_TOKEN, CIS_COOKIE_SECURE=1, CIS_ALLOWED_HOSTS.
"""
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'backend'))

# Em serverless não há worker embutido nem agendador.
os.environ.setdefault('CIS_EMBEDDED_WORKER', '0')

from cis.api import app  # noqa: E402

# A Vercel (runtime Python ASGI) usa o símbolo ``app``.
