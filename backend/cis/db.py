"""Fábrica de conexões de banco.

Por padrão usa SQLite local (modo EXE/local e testes — caminho inalterado e testado).
Quando ``TURSO_DATABASE_URL`` está definido e a biblioteca ``libsql_experimental`` está
disponível (deploy na Vercel), abre uma réplica embarcada que sincroniza com o Turso.

libSQL é um fork do SQLite, então o SQL e as migrações do CIS valem nos dois modos.
Em serverless o disco é efêmero: a réplica local vive em /tmp e é ressincronizada do
Turso a cada invocação; chame ``sync(conn)`` após escritas para empurrar ao Turso.
"""
from __future__ import annotations

import os
import sqlite3
from pathlib import Path

try:  # opcional — só necessário no modo Turso
    import libsql_experimental as _libsql  # type: ignore
except Exception:  # noqa: BLE001
    _libsql = None


def _truthy(v: str) -> bool:
    return str(v).strip().lower() in ('1', 'true', 'yes', 'on')


def use_turso() -> bool:
    # Turso só é ativado com opt-in explícito (CIS_ENABLE_TURSO=1) + URL definida.
    # Em serverless (Vercel) o libSQL é instável, então por padrão fica DESLIGADO e
    # o app usa SQLite — garantindo que login e navegação funcionem. Em container,
    # defina CIS_ENABLE_TURSO=1 para usar o Turso de verdade.
    return _truthy(os.environ.get('CIS_ENABLE_TURSO', '')) and bool(os.environ.get('TURSO_DATABASE_URL'))


def turso_ready() -> bool:
    return use_turso() and _libsql is not None


def _replica_path(path: Path) -> str:
    # Em serverless, só /tmp é gravável; usa o nome do banco lá.
    base = Path(os.environ.get('CIS_REPLICA_DIR', '/tmp/cis-replica'))
    base.mkdir(parents=True, exist_ok=True)
    return str(base / Path(path).name)


_turso_broken = False  # memoiza falha do Turso no processo (evita repetir timeouts)


def connect(path: Path, timeout: int = 30) -> sqlite3.Connection:
    """Abre uma conexão para o caminho dado, no modo ativo (SQLite ou Turso).

    O libSQL conecta de forma preguiçosa, então validamos a conexão (sync + query)
    ANTES de devolvê-la. Se qualquer etapa falhar — lib ausente, rede, token, API —
    cai para SQLite local em vez de derrubar a aplicação. Essencial em serverless:
    um Turso quebrado nunca pode envenenar o banco inteiro.
    """
    global _turso_broken
    if turso_ready() and not _turso_broken:
        try:
            conn = _libsql.connect(
                _replica_path(path),
                sync_url=os.environ['TURSO_DATABASE_URL'],
                auth_token=os.environ.get('TURSO_AUTH_TOKEN', ''),
            )
            conn.sync()                 # puxa o estado do Turso (falha aqui = Turso inacessível)
            conn.execute('SELECT 1')    # valida que a conexão responde a queries
            return conn  # type: ignore[return-value]
        except Exception:  # noqa: BLE001 — Turso indisponível: desliga e usa SQLite local
            _turso_broken = True
    return sqlite3.connect(path, timeout=timeout)


def libsql_available() -> bool:
    """Indica se este backend tem a biblioteca libSQL embutida (necessária p/ Turso)."""
    return _libsql is not None


def probe_turso(database_url: str, auth_token: str) -> tuple[bool, str]:
    """Testa credenciais do Turso sem alterar o estado global. Retorna (ok, erro).

    Usado antes de salvar as credenciais no bootstrap, para dar feedback imediato
    ao usuário em vez de só descobrir a falha no próximo início.
    """
    if _libsql is None:
        return False, 'Biblioteca libSQL não disponível neste backend (não é possível conectar ao Turso aqui).'
    import tempfile
    probe = Path(tempfile.gettempdir()) / f'cis-probe-{os.getpid()}.db'
    try:
        conn = _libsql.connect(str(probe), sync_url=database_url, auth_token=auth_token or '')
        conn.sync()
        conn.execute('SELECT 1')
        return True, ''
    except Exception as exc:  # noqa: BLE001
        return False, f'{type(exc).__name__}: {exc}'
    finally:
        try:
            probe.unlink()
        except Exception:  # noqa: BLE001
            pass


def finish(conn) -> None:
    """Após commit, empurra as mudanças ao Turso (no-op no SQLite local)."""
    if turso_ready():
        try:
            conn.sync()
        except Exception:  # noqa: BLE001
            pass
