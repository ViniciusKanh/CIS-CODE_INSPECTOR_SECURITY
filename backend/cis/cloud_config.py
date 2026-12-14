"""Bootstrap de banco na nuvem (Turso) para os modos EXE e local.

Problema que resolve: as credenciais do Turso guardadas *dentro* do banco (cofre)
não podem ser usadas para ABRIR o próprio banco — é preciso tê-las ANTES de conectar.
Por isso o EXE "esquecia" o Turso e exigia novo cadastro. Este módulo guarda um
arquivo de bootstrap (``cloud.json``) no diretório de dados e o aplica às variáveis
de ambiente no início do processo, antes de qualquer conexão com o banco.

Segurança:
- O token do Turso e a ``secret_key`` NUNCA são devolvidos ao frontend (apenas flags
  ``*_set`` indicando presença).
- O arquivo é gravado com permissão restrita (0600) quando o SO suporta.
- Variáveis de ambiente reais (Vercel/container) têm PRIORIDADE sobre o cloud.json:
  ``apply_to_env`` só preenche o que estiver faltando. Assim a Vercel continua
  intocada (lá o cloud.json nem existe) e o EXE passa a herdar as credenciais.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

# Mapeia chaves do cloud.json -> variáveis de ambiente lidas pelo restante do backend.
_ENV_MAP = {
    'turso_database_url': 'TURSO_DATABASE_URL',
    'turso_auth_token': 'TURSO_AUTH_TOKEN',
    'secret_key': 'CIS_SECRET_KEY',
}


def _path() -> Path:
    # Importa config de forma preguiçosa para evitar import circular no carregamento.
    from . import config
    return Path(config.DATA) / 'cloud.json'


def load() -> dict:
    """Lê o cloud.json. Ausente ou corrompido => dict vazio (nunca levanta)."""
    try:
        data = json.loads(_path().read_text(encoding='utf-8'))
        return data if isinstance(data, dict) else {}
    except Exception:  # noqa: BLE001 — arquivo ausente/inválido: trata como vazio
        return {}


def save(data: dict) -> None:
    """Grava o cloud.json com permissão restrita (0600 onde houver suporte)."""
    p = _path()
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding='utf-8')
    try:
        os.chmod(p, 0o600)
    except Exception:  # noqa: BLE001 — Windows/SO sem suporte a chmod
        pass


def clear() -> None:
    """Remove o cloud.json (volta ao banco local no próximo início)."""
    try:
        _path().unlink()
    except FileNotFoundError:
        pass
    except Exception:  # noqa: BLE001
        pass


def apply_to_env() -> None:
    """Injeta as credenciais do cloud.json no ambiente, sem sobrescrever o env real.

    Chamado no início do processo (antes de qualquer conexão). O que já estiver
    definido no ambiente (Vercel, container, dev) vence — o cloud.json só preenche
    lacunas, que é o caso do EXE. Idempotente.
    """
    data = load()
    if not data:
        return
    for key, env in _ENV_MAP.items():
        val = str(data.get(key, '') or '').strip()
        if val and not os.environ.get(env):
            os.environ[env] = val
    # Liga o Turso quando há URL e o usuário habilitou (sem sobrescrever env real).
    if data.get('enabled') and os.environ.get('TURSO_DATABASE_URL') and not os.environ.get('CIS_ENABLE_TURSO'):
        os.environ['CIS_ENABLE_TURSO'] = '1'


def status() -> dict:
    """Status mascarado para o frontend — nunca devolve token nem secret key."""
    data = load()
    return {
        'enabled': bool(data.get('enabled')),
        'database_url': str(data.get('turso_database_url', '') or ''),  # host do banco, não é segredo
        'token_set': bool(str(data.get('turso_auth_token', '') or '').strip()) or bool(os.environ.get('TURSO_AUTH_TOKEN')),
        'secret_set': bool(str(data.get('secret_key', '') or '').strip()) or bool(os.environ.get('CIS_SECRET_KEY')),
        'config_path': str(_path()),
    }
