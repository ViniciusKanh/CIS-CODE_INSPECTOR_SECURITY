"""Configuração central do CIS.

Todos os valores podem ser sobrescritos por variáveis de ambiente ``CIS_*``.
Os módulos devem ler ``config.DATA`` no momento do uso (e não copiá-lo na
importação), pois testes e workers isolados redefinem o diretório de dados.
"""
from pathlib import Path
import os

VERSION = '0.6.0'
ROOT = Path(__file__).resolve().parents[2]


def _int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


def _bool(name: str, default: bool) -> bool:
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() in {'1', 'true', 'yes', 'sim', 'on'}


DATA = Path(os.environ.get('CIS_DATA_DIR', str(ROOT / 'data'))).resolve()
FRONTEND_DIST = Path(os.environ.get('CIS_FRONTEND_DIST', str(ROOT / 'frontend' / 'dist'))).resolve()
LEGACY_FRONTEND = ROOT / 'frontend-legacy'
RULES_DIR = ROOT / 'rules'
# Binários de scanners provisionados por scripts/install_tools.py (somente leitura para o worker).
# CIS_TOOLS_DIR aceita VÁRIAS pastas separadas por os.pathsep (ex.: no Windows
# "C:\proj\.venv\Scripts;C:\proj\tools\bin"), para o EXE achar scanners de um venv.
_tools_raw = os.environ.get('CIS_TOOLS_DIR', str(ROOT / 'tools' / 'bin'))
TOOLS_DIRS = [Path(p).resolve() for p in _tools_raw.split(os.pathsep) if p.strip()] or [(ROOT / 'tools' / 'bin').resolve()]
TOOLS_DIR = TOOLS_DIRS[0]  # pasta primária (onde o install_tools grava os binários)
# Inclui o diretório do interpretador (venv/Scripts no Windows, venv/bin em POSIX) na busca de ferramentas.
INCLUDE_INTERPRETER_DIR = _bool('CIS_INCLUDE_INTERPRETER_DIR', True)

# Limites de ingestão (proteção contra ZIP Bomb e exaustão de disco).
MAX_ARCHIVE = _int('CIS_MAX_ARCHIVE', 25 * 1024 * 1024)
MAX_UNPACKED = _int('CIS_MAX_UNPACKED', 100 * 1024 * 1024)
MAX_ENTRIES = _int('CIS_MAX_ENTRIES', 10000)
MAX_FILE = _int('CIS_MAX_FILE', 512 * 1024)
MAX_FINDINGS = _int('CIS_MAX_FINDINGS', 2000)
MAX_COMPRESSION_RATIO = _int('CIS_MAX_COMPRESSION_RATIO', 200)

# Limites de execução.
MAX_QUEUE = _int('CIS_MAX_QUEUE', 20)           # auditorias aguardando na fila (por workspace)
WORKERS = _int('CIS_WORKERS', 1)                # auditorias simultâneas por processo de worker
EMBEDDED_WORKER = _bool('CIS_EMBEDDED_WORKER', True)  # False: API sem worker; rode `python -m cis.worker`
SCAN_TIMEOUT = _int('CIS_SCAN_TIMEOUT', 900)          # segundos por auditoria
TOOL_TIMEOUT = _int('CIS_TOOL_TIMEOUT', 300)          # segundos por scanner externo
TOOL_OUTPUT_LIMIT = _int('CIS_TOOL_OUTPUT_LIMIT', 32 * 1024 * 1024)
WORKER_MEMORY_MB = _int('CIS_WORKER_MEMORY_MB', 4096)  # RLIMIT_AS em POSIX; 0 desativa
WORKER_MODE = os.environ.get('CIS_WORKER_MODE', 'process')  # process | inline (testes)
SNAPSHOT_LIMIT = _int('CIS_SNAPSHOT_LIMIT', 60 * 1024 * 1024)

# Rede: por padrão o CIS não usa proxy do sistema para evitar desvio de tráfego.
USE_SYSTEM_PROXY = _bool('CIS_USE_SYSTEM_PROXY', False)

# Projetos locais: somente diretórios dentro destas raízes podem ser inspecionados.
LOCAL_ROOTS = [Path(p).resolve() for p in os.environ.get('CIS_LOCAL_ROOTS', '').split(os.pathsep) if p.strip()]

# Segredo do webhook do GitHub (HMAC SHA-256). Sem segredo, o webhook fica desativado.
GITHUB_WEBHOOK_SECRET = os.environ.get('CIS_GITHUB_WEBHOOK_SECRET', '')

ALLOWED_HOSTS = [h.strip() for h in os.environ.get('CIS_ALLOWED_HOSTS', 'localhost,127.0.0.1,testserver').split(',') if h.strip()]

# Autenticação e contas.
REQUIRE_AUTH = _bool('CIS_REQUIRE_AUTH', True)           # exige login para a API (exceto rotas públicas)
ALLOW_SELF_REGISTER = _bool('CIS_ALLOW_SELF_REGISTER', True)  # permite criar conta na tela de login
COOKIE_SECURE = _bool('CIS_COOKIE_SECURE', False)        # True em produção (HTTPS)
SECRET_KEY = os.environ.get('CIS_SECRET_KEY', '')        # chave-mestra do cofre (obrigatória na Vercel)
