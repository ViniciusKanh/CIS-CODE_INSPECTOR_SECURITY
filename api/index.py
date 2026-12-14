"""Ponto de entrada serverless da Vercel para a API do CIS (ASGI/FastAPI).

A Vercel detecta arquivos em ``api/`` como funções. Este módulo coloca ``backend`` no
caminho de importação e reexpõe o app FastAPI. As rotas de ``/api/*`` são servidas aqui
(via rewrite no vercel.json); o frontend estático sai de ``frontend/dist``.

IMPORTANTE: as auditorias (workers, varreduras longas) NÃO rodam em serverless — use o
app desktop (EXE) para isso. Defina na Vercel: CIS_SECRET_KEY, CIS_ADMIN_EMAIL/PASSWORD,
TURSO_DATABASE_URL, TURSO_AUTH_TOKEN (e, se usar domínio próprio, CIS_ALLOWED_HOSTS).
"""
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'backend'))

# --- Ambiente serverless: o disco é somente-leitura, exceto /tmp -----------
os.environ.setdefault('CIS_EMBEDDED_WORKER', '0')         # sem workers/agendador
os.environ.setdefault('CIS_DATA_DIR', '/tmp/cis-data')     # SQLite/efêmero em /tmp
os.environ.setdefault('CIS_REPLICA_DIR', '/tmp/cis-replica')  # réplica do Turso
os.environ.setdefault('CIS_COOKIE_SECURE', '1')            # HTTPS na Vercel
os.environ.setdefault('CIS_ALLOW_SELF_REGISTER', '0')
# Sessões sem estado: cada invocação serverless é uma instância diferente, então a
# sessão NÃO pode viver no banco /tmp (não é compartilhado). O token assinado resolve.
os.environ.setdefault('CIS_STATELESS_SESSIONS', '1')
# Aceita os domínios da Vercel; adicione o seu domínio em CIS_ALLOWED_HOSTS se tiver.
os.environ.setdefault('CIS_ALLOWED_HOSTS', 'localhost,127.0.0.1,*.vercel.app')

from cis.api import app  # noqa: E402

# Em serverless a Vercel pode NÃO executar o lifespan do ASGI, então as tabelas
# nunca seriam criadas e toda requisição daria 500. Inicializa aqui, na carga do
# módulo (uma vez por cold start), de forma tolerante a falhas.
import logging as _logging  # noqa: E402
from cis import store as _store, accounts as _accounts  # noqa: E402

# Inicializa cada banco de forma independente: uma falha não pode impedir a outra
# (ex.: tabela de contas precisa existir mesmo se os workspaces falharem).
for _name, _fn in (('workspaces', _store.init_all), ('accounts', _accounts.init)):
    try:
        _fn()
    except Exception as _exc:  # noqa: BLE001
        _logging.getLogger('cis').warning('Falha ao inicializar %s em serverless: %s', _name, _exc)

# A Vercel (runtime Python ASGI) usa o símbolo ``app``.
