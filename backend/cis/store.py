"""Persistência SQLite com migrações versionadas e workspaces separados.

Workspaces:
- ``real``: resultados de auditorias reais (``data/cis.db``);
- ``demo``: dados sintéticos de demonstração (``data/demo.db``), fisicamente separados.

Todas as consultas são parametrizadas. O workspace ativo é resolvido por
``contextvars`` (definido pelo middleware da API) ou explicitamente pelo worker.
"""
from __future__ import annotations

import contextvars
import json
import sqlite3
from datetime import datetime, timezone, timedelta
from pathlib import Path
from uuid import uuid4

from . import config
from . import db as _db
from .models import VALIDATION_STATES, NOTE_REQUIRED, SEVERITIES, OPEN_STATES

WORKSPACES = ('real', 'demo')
workspace: contextvars.ContextVar[str] = contextvars.ContextVar('cis_workspace', default='real')

# Mantido por compatibilidade com testes antigos que fazem monkeypatch de store.DATA.
DATA = None


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def data_dir() -> Path:
    return Path(DATA) if DATA is not None else config.DATA


def db_path(ws: str | None = None) -> Path:
    ws = ws or workspace.get()
    if ws not in WORKSPACES:
        raise ValueError('Workspace inválido.')
    return data_dir() / ('cis.db' if ws == 'real' else 'demo.db')


def connect(ws: str | None = None) -> sqlite3.Connection:
    data_dir().mkdir(parents=True, exist_ok=True)
    db = _db.connect(db_path(ws))
    try:
        db.row_factory = sqlite3.Row
        db.execute('PRAGMA foreign_keys = ON')
        db.execute('PRAGMA busy_timeout = 30000')
    except Exception:  # noqa: BLE001 — libSQL/Turso pode não suportar todos os PRAGMAs
        pass
    return db


# ---------------------------------------------------------------- migrações

def _columns(db, table):
    return {r['name'] for r in db.execute(f'PRAGMA table_info({table})')}


def _m1(db):
    """Esquema 0.2: projetos, auditorias estendidas, achados, eventos e configurações."""
    db.execute('CREATE TABLE IF NOT EXISTS audits (id TEXT PRIMARY KEY, source TEXT NOT NULL, created TEXT NOT NULL, status TEXT NOT NULL, result TEXT, error TEXT)')
    existing = _columns(db, 'audits')
    for name, decl in [
        ('project_id', 'TEXT'), ('source_type', "TEXT NOT NULL DEFAULT 'zip'"), ('ref', 'TEXT'),
        ('commit_sha', 'TEXT'), ('profile', "TEXT NOT NULL DEFAULT 'standard'"), ('stage', 'TEXT'),
        ('progress', 'REAL NOT NULL DEFAULT 0'), ('started', 'TEXT'), ('finished', 'TEXT'),
        ('cancel_requested', 'INTEGER NOT NULL DEFAULT 0'), ('options', 'TEXT'),
        ('trigger', "TEXT NOT NULL DEFAULT 'manual'"),
    ]:
        if name not in existing:
            db.execute(f'ALTER TABLE audits ADD COLUMN {name} {decl}')
    db.executescript('''
    CREATE TABLE IF NOT EXISTS projects (
        id TEXT PRIMARY KEY, name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '',
        source_type TEXT NOT NULL, source_url TEXT NOT NULL DEFAULT '', default_ref TEXT NOT NULL DEFAULT '',
        owner TEXT NOT NULL DEFAULT 'local', tags TEXT NOT NULL DEFAULT '[]', config TEXT NOT NULL DEFAULT '{}',
        created TEXT NOT NULL, updated TEXT NOT NULL, archived INTEGER NOT NULL DEFAULT 0);
    CREATE TABLE IF NOT EXISTS findings (
        audit_id TEXT NOT NULL REFERENCES audits(id) ON DELETE CASCADE, id TEXT NOT NULL,
        fingerprint TEXT NOT NULL, rule TEXT NOT NULL, title TEXT NOT NULL, severity TEXT NOT NULL,
        confidence TEXT NOT NULL, status TEXT NOT NULL, category TEXT NOT NULL, cwe TEXT, cve TEXT,
        file TEXT NOT NULL, line INTEGER NOT NULL, scanner TEXT NOT NULL, agent TEXT NOT NULL,
        created TEXT NOT NULL, data TEXT NOT NULL, PRIMARY KEY (audit_id, id));
    CREATE INDEX IF NOT EXISTS ix_findings_sev ON findings(severity);
    CREATE INDEX IF NOT EXISTS ix_findings_fp ON findings(fingerprint);
    CREATE TABLE IF NOT EXISTS finding_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT, audit_id TEXT NOT NULL, finding_id TEXT NOT NULL,
        at TEXT NOT NULL, from_status TEXT, to_status TEXT NOT NULL, note TEXT NOT NULL DEFAULT '',
        actor TEXT NOT NULL DEFAULT 'local');
    CREATE TABLE IF NOT EXISTS audit_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT, audit_id TEXT NOT NULL, at TEXT NOT NULL,
        kind TEXT NOT NULL, stage TEXT, agent TEXT, message TEXT NOT NULL, data TEXT);
    CREATE INDEX IF NOT EXISTS ix_events_audit ON audit_events(audit_id, id);
    CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS remediations (
        id TEXT PRIMARY KEY, audit_id TEXT NOT NULL, finding_id TEXT NOT NULL, created TEXT NOT NULL,
        status TEXT NOT NULL, file TEXT NOT NULL, patch TEXT NOT NULL, rationale TEXT NOT NULL,
        impact TEXT NOT NULL DEFAULT '', tests TEXT NOT NULL DEFAULT '', reinspection TEXT,
        decided_at TEXT, note TEXT NOT NULL DEFAULT '');
    CREATE TABLE IF NOT EXISTS schedules (
        id TEXT PRIMARY KEY, project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
        interval_hours INTEGER NOT NULL, profile TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1,
        last_run TEXT, next_run TEXT NOT NULL, created TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS notifications (
        id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT NOT NULL, level TEXT NOT NULL,
        title TEXT NOT NULL, message TEXT NOT NULL, link TEXT, read INTEGER NOT NULL DEFAULT 0);
    CREATE TABLE IF NOT EXISTS ai_usage (
        id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT NOT NULL, provider TEXT NOT NULL, model TEXT NOT NULL,
        purpose TEXT NOT NULL, audit_id TEXT, prompt_tokens INTEGER NOT NULL DEFAULT 0,
        completion_tokens INTEGER NOT NULL DEFAULT 0, estimated INTEGER NOT NULL DEFAULT 0);
    CREATE INDEX IF NOT EXISTS ix_audits_project ON audits(project_id, created);
    ''')
    # Auditorias 0.1 guardavam os achados dentro do JSON do resultado: copia-os para a tabela.
    for row in db.execute("SELECT id, created, result FROM audits WHERE result IS NOT NULL").fetchall():
        res = _loads(row['result'], {}) or {}
        for f in res.get('findings') or []:
            if not isinstance(f, dict) or not f.get('id') or not f.get('rule'):
                continue
            db.execute('INSERT OR IGNORE INTO findings VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
                       (row['id'], f['id'], f.get('fingerprint') or f['id'], f['rule'], f.get('title', ''), f.get('severity', 'INFO'), f.get('confidence', 'MEDIUM'),
                        f.get('status', 'REVIEW_REQUIRED'), f.get('category', ''), f.get('cwe', ''), f.get('cve', ''), f.get('file', ''), int(f.get('line') or 0),
                        f.get('scanner', 'cis-static'), f.get('agent', ''), row['created'], _dumps(f)))


def _m2(db):
    """Fila durável: especificação da tarefa, worker responsável e batimento (heartbeat)."""
    existing = _columns(db, 'audits')
    for name in ('spec', 'worker', 'heartbeat'):
        if name not in existing:
            db.execute(f'ALTER TABLE audits ADD COLUMN {name} TEXT')
    db.execute('CREATE INDEX IF NOT EXISTS ix_audits_queue ON audits(status, created)')


MIGRATIONS = [(1, 'esquema 0.2 (projetos, achados, eventos, configurações)', _m1), (2, 'fila durável de auditorias', _m2)]
STALE_SECONDS = 180  # worker sem batimento por mais tempo é considerado perdido


def init(ws: str | None = None):
    """Aplica migrações pendentes e marca auditorias interrompidas como falhas."""
    with connect(ws) as db:
        db.execute('CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied TEXT NOT NULL)')
        applied = {r['version'] for r in db.execute('SELECT version FROM schema_migrations')}
        for version, name, fn in MIGRATIONS:
            if version not in applied:
                fn(db)
                db.execute('INSERT INTO schema_migrations VALUES (?,?,?)', (version, name, now()))
        # Fila durável: auditorias na fila sobrevivem a reinícios. Só são encerradas as que estavam em
        # execução sem batimento recente (worker perdido) e entradas sem especificação (versões antigas).
        stale = (datetime.now(timezone.utc) - timedelta(seconds=STALE_SECONDS)).isoformat()
        db.execute("UPDATE audits SET status='failed', error='Processamento interrompido (worker perdido ou reinício).', finished=? "
                   "WHERE (status='running' AND (heartbeat IS NULL OR heartbeat < ?)) OR (status='queued' AND spec IS NULL)", (now(), stale))


def init_all():
    for ws in WORKSPACES:
        init(ws)


def schema_version(ws=None) -> int:
    with connect(ws) as db:
        row = db.execute('SELECT MAX(version) v FROM schema_migrations').fetchone()
        return row['v'] or 0


def _loads(value, default=None):
    if value is None:
        return default
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return default


def _dumps(value):
    return json.dumps(value, ensure_ascii=False)


# ---------------------------------------------------------------- configurações

DEFAULT_SETTINGS = {
    'privacy': {'retain_source': True, 'allow_network': False, 'allow_ai_code_transfer': False, 'retention_days': 90},
    'limits': {'max_tokens_per_request': 2000, 'max_tokens_per_day': 200000, 'tool_timeout': config.TOOL_TIMEOUT, 'scan_timeout': config.SCAN_TIMEOUT},
    'ai': {'provider': 'none', 'model': '', 'ollama_url': 'http://127.0.0.1:11434', 'agents': {}},
    'scanners': {'disabled': []},
    'ui': {'theme': 'dark', 'density': 'comfortable'},
    'gate': {'max_critical': 0, 'max_high': 0, 'max_medium': -1, 'min_confidence': 'MEDIUM'},
}


def get_settings(ws=None) -> dict:
    result = json.loads(json.dumps(DEFAULT_SETTINGS))
    with connect(ws) as db:
        for row in db.execute('SELECT key, value FROM settings'):
            value = _loads(row['value'], {})
            if row['key'] in result and isinstance(value, dict):
                result[row['key']].update(value)
    return result


def set_settings(section: str, values: dict, ws=None) -> dict:
    if section not in DEFAULT_SETTINGS:
        raise ValueError('Seção de configuração desconhecida.')
    defaults = DEFAULT_SETTINGS[section]
    clean = {}
    for k, v in values.items():
        if k not in defaults:
            continue
        expected = type(defaults[k])
        # bool é subclasse de int: valida explicitamente para evitar "false" (str) ou 1 (int) em flags.
        if expected is bool and not isinstance(v, bool) or expected is int and (isinstance(v, bool) or not isinstance(v, int)) \
                or expected in (str, list, dict) and not isinstance(v, expected):
            raise ValueError(f'Tipo inválido para {section}.{k}.')
        clean[k] = v
    current = get_settings(ws)[section]
    current.update(clean)
    with connect(ws) as db:
        db.execute('INSERT INTO settings VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value', (section, _dumps(current)))
    return current


# ---------------------------------------------------------------- projetos

def create_project(name, source_type, source_url='', description='', default_ref='', owner='local', tags=None, cfg=None, ws=None):
    pid = uuid4().hex
    with connect(ws) as db:
        db.execute('INSERT INTO projects (id,name,description,source_type,source_url,default_ref,owner,tags,config,created,updated) VALUES (?,?,?,?,?,?,?,?,?,?,?)',
                   (pid, name, description, source_type, source_url, default_ref, owner, _dumps(tags or []), _dumps(cfg or {}), now(), now()))
    return get_project(pid, ws)


def _project_row(row, db):
    item = dict(row)
    item['tags'] = _loads(item['tags'], [])
    item['config'] = _loads(item['config'], {})
    last = db.execute("SELECT id, status, created, result, commit_sha, ref FROM audits WHERE project_id=? ORDER BY created DESC LIMIT 1", (item['id'],)).fetchone()
    item['audit_count'] = db.execute('SELECT COUNT(*) c FROM audits WHERE project_id=?', (item['id'],)).fetchone()['c']
    item['last_audit'] = None
    if last:
        res = _loads(last['result'], {}) or {}
        item['last_audit'] = {'id': last['id'], 'status': last['status'], 'created': last['created'], 'commit': last['commit_sha'], 'ref': last['ref'],
                              'counts': res.get('counts'), 'score': (res.get('score') or {}).get('value'),
                              'languages': res.get('languages', {}), 'frameworks': (res.get('inventory') or {}).get('frameworks', []),
                              'dependency_count': len((res.get('dependencies') or {}).get('components', []))}
    return item


def get_project(pid, ws=None):
    with connect(ws) as db:
        row = db.execute('SELECT * FROM projects WHERE id=?', (pid,)).fetchone()
        return _project_row(row, db) if row else None


def list_projects(include_archived=False, ws=None):
    with connect(ws) as db:
        rows = db.execute('SELECT * FROM projects WHERE archived=0 OR ? ORDER BY updated DESC', (1 if include_archived else 0,)).fetchall()
        return [_project_row(r, db) for r in rows]


def update_project(pid, values: dict, ws=None):
    allowed = {'name', 'description', 'source_url', 'default_ref', 'owner', 'tags', 'config', 'archived'}
    sets, params = [], []
    for key, value in values.items():
        if key in allowed and value is not None:
            sets.append(f'{key}=?')
            params.append(_dumps(value) if key in {'tags', 'config'} else value)
    if not sets:
        return get_project(pid, ws)
    sets.append('updated=?'); params.append(now()); params.append(pid)
    with connect(ws) as db:
        db.execute(f'UPDATE projects SET {", ".join(sets)} WHERE id=?', params)
    return get_project(pid, ws)


def delete_project(pid, ws=None):
    with connect(ws) as db:
        busy = db.execute("SELECT COUNT(*) c FROM audits WHERE project_id=? AND status IN ('queued','running')", (pid,)).fetchone()['c']
        if busy:
            return 0
        ids = [r['id'] for r in db.execute('SELECT id FROM audits WHERE project_id=?', (pid,))]
        for aid in ids:
            _delete_audit_rows(db, aid)
        return db.execute('DELETE FROM projects WHERE id=?', (pid,)).rowcount


# ---------------------------------------------------------------- auditorias

def create(id, source, source_type='zip', project_id=None, ref=None, profile='standard', options=None, trigger='manual', ws=None):
    with connect(ws) as db:
        db.execute('INSERT INTO audits (id, source, created, status, project_id, source_type, ref, profile, options, trigger, progress) VALUES (?,?,?,?,?,?,?,?,?,?,0)',
                   (id, source, now(), 'queued', project_id, source_type, ref, profile, _dumps(options or {}), trigger))
        if project_id:
            db.execute('UPDATE projects SET updated=? WHERE id=?', (now(), project_id))


def update(id, status, result=None, error=None, ws=None):
    """Atualiza estado final/intermediário. Achados são gravados em tabela própria."""
    with connect(ws) as db:
        fields = ['status=?']; params = [status]
        if status == 'running':
            fields.append('started=COALESCE(started, ?)'); params.append(now())
        if status in ('completed', 'failed', 'cancelled'):
            fields.append('finished=?'); params.append(now())
            if status == 'completed':
                fields.append('progress=1')
        if result is not None:
            findings = result.get('findings', [])
            stored = {k: v for k, v in result.items() if k != 'findings'}
            fields.append('result=?'); params.append(_dumps(stored))
            _save_findings(db, id, findings)
        if error is not None:
            fields.append('error=?'); params.append(error)
        params.append(id)
        db.execute(f'UPDATE audits SET {", ".join(fields)} WHERE id=?', params)


def set_progress(id, stage, progress, commit_sha=None, ws=None):
    with connect(ws) as db:
        if commit_sha:
            db.execute('UPDATE audits SET stage=?, progress=?, commit_sha=?, heartbeat=? WHERE id=?', (stage, progress, commit_sha, now(), id))
        else:
            db.execute('UPDATE audits SET stage=?, progress=?, heartbeat=? WHERE id=?', (stage, progress, now(), id))


def _save_findings(db, audit_id, findings):
    audit = db.execute('SELECT project_id FROM audits WHERE id=?', (audit_id,)).fetchone()
    inherited = {}
    if audit and audit['project_id']:
        # Decisões humanas anteriores (falso positivo / risco aceito) são herdadas por impressão digital.
        for row in db.execute('''SELECT f.fingerprint, f.status FROM findings f JOIN audits a ON a.id=f.audit_id
                                  WHERE a.project_id=? AND a.id<>? AND f.status IN ('FALSE_POSITIVE','RISK_ACCEPTED')
                                  ORDER BY a.created''', (audit['project_id'], audit_id)):
            inherited[row['fingerprint']] = row['status']
    db.execute('DELETE FROM findings WHERE audit_id=?', (audit_id,))
    for f in findings:
        status = f.get('status', 'REVIEW_REQUIRED')
        fp = f.get('fingerprint') or f['id']
        if fp in inherited:
            status = inherited[fp]
            f = {**f, 'inherited_status': True}
        f = {**f, 'status': status}
        db.execute('INSERT OR REPLACE INTO findings VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
                   (audit_id, f['id'], fp, f['rule'], f['title'], f['severity'], f.get('confidence', 'MEDIUM'), status,
                    f.get('category', ''), f.get('cwe', ''), f.get('cve', ''), f['file'], int(f.get('line', 0)),
                    f.get('scanner', ''), f.get('agent', ''), now(), _dumps(f)))
        if status != 'REVIEW_REQUIRED':
            db.execute('INSERT INTO finding_events (audit_id, finding_id, at, from_status, to_status, note, actor) VALUES (?,?,?,?,?,?,?)',
                       (audit_id, f['id'], now(), 'REVIEW_REQUIRED', status, 'Decisão herdada de auditoria anterior do mesmo projeto.', 'system'))


def _finding_row(row):
    data = _loads(row['data'], {})
    data['status'] = row['status']
    data['audit_id'] = row['audit_id']
    return data


def findings_for(audit_id, ws=None):
    with connect(ws) as db:
        rows = db.execute('SELECT * FROM findings WHERE audit_id=?', (audit_id,)).fetchall()
    items = [_finding_row(r) for r in rows]
    items.sort(key=lambda f: (SEVERITIES.index(f['severity']) if f['severity'] in SEVERITIES else 9, f['file'], f['line']))
    return items


def _upgrade_result(result):
    """Completa resultados gravados pela versão 0.1 com os campos do contrato 0.2."""
    if not isinstance(result, dict) or 'score' in result:
        return result
    from .engine import compute_score
    result.setdefault('coverage', {})
    result['score'] = compute_score(result.get('findings') or [], result['coverage'])
    result.setdefault('architecture', {'components': [], 'edges': [], 'entry_points': [], 'trust_boundaries': [],
                                       'modules': {'count': 0, 'edges': [], 'top_coupled': [], 'cycles': [], 'group_cohesion': {}, 'notes': ''},
                                       'debt': {'todo': 0, 'large_files': [], 'long_functions': 0, 'bare_except': 0}})
    result.setdefault('dependencies', {'components': [], 'manifests': [], 'stats': {}, 'vulnerabilities': [], 'osv': 'not_run'})
    result.setdefault('data_flows', [])
    result.setdefault('threat_model', {'summary': {'risk_rating': 'não avaliado', 'attack_paths': 0, 'critical_paths': 0, 'unauthenticated_paths': 0, 'confirmed_exploitable': 0}, 'exposure': {}, 'attack_paths': [], 'stride': {}, 'disclaimer': 'Auditoria da versão 0.1/0.2: sem modelagem de ameaças.'})
    result.setdefault('inventory', {'frameworks': [], 'iac': [], 'external_hosts': [], 'ai_providers': [], 'databases': []})
    for key in ('tools', 'recommendations', 'skipped_files'):
        result.setdefault(key, [])
    result.setdefault('gaps', ['Auditoria executada pela versão 0.1: sem scanners externos, arquitetura ou inventário de dependências.'])
    result['legacy'] = True
    return result


def _audit_row(row, with_result=True, db=None):
    item = dict(row)
    item.pop('spec', None)  # caminhos internos da fila não são expostos pela API
    item['options'] = _loads(item.get('options'), {})
    result = _upgrade_result(_loads(item.pop('result', None), None))
    if with_result:
        item['result'] = result
        if result is not None:
            item['result']['findings'] = findings_for(item['id'])
    else:
        item['summary'] = None
        if result:
            item['summary'] = {'counts': result.get('counts'), 'score': (result.get('score') or {}).get('value'),
                               'coverage': (result.get('coverage') or {}).get('scanned'), 'duration': result.get('duration_seconds')}
    return item


def get(id=None, ws=None):
    with connect(ws) as db:
        if id:
            row = db.execute('SELECT * FROM audits WHERE id=?', (id,)).fetchone()
            return _audit_row(row) if row else None
        rows = db.execute('SELECT * FROM audits ORDER BY created DESC LIMIT 200').fetchall()
        return [_audit_row(r, with_result=False) for r in rows]


def audits_for_project(pid, ws=None):
    with connect(ws) as db:
        rows = db.execute('SELECT * FROM audits WHERE project_id=? ORDER BY created DESC', (pid,)).fetchall()
        return [_audit_row(r, with_result=False) for r in rows]


def status_of(id, ws=None):
    with connect(ws) as db:
        row = db.execute('SELECT status, cancel_requested FROM audits WHERE id=?', (id,)).fetchone()
        return dict(row) if row else None


def request_cancel(id, ws=None):
    with connect(ws) as db:
        # Ainda na fila: cancela imediatamente (nenhum worker a reservou).
        if db.execute("UPDATE audits SET status='cancelled', cancel_requested=1, finished=?, error='Cancelada antes do início.' WHERE id=? AND status='queued'", (now(), id)).rowcount:
            return 1
        return db.execute("UPDATE audits SET cancel_requested=1 WHERE id=? AND status='running'", (id,)).rowcount


# ---------------------------------------------------------------- fila durável

def save_spec(id, spec, ws=None):
    """Publica a tarefa na fila (uma auditoria só é reservável depois de ter especificação)."""
    with connect(ws) as db:
        db.execute('UPDATE audits SET spec=? WHERE id=?', (_dumps(spec), id))


def count_pending(ws=None):
    with connect(ws) as db:
        return db.execute("SELECT COUNT(*) c FROM audits WHERE status='queued' AND spec IS NOT NULL").fetchone()['c']


def claim_next(worker_id, ws=None):
    """Reserva atomicamente a próxima auditoria da fila (seguro entre processos que compartilham o banco)."""
    db = connect(ws)
    db.isolation_level = None
    try:
        db.execute('BEGIN IMMEDIATE')
        row = db.execute("SELECT id, spec FROM audits WHERE status='queued' AND spec IS NOT NULL AND cancel_requested=0 ORDER BY created LIMIT 1").fetchone()
        if not row:
            db.execute('COMMIT')
            return None
        db.execute("UPDATE audits SET status='running', worker=?, heartbeat=?, started=COALESCE(started, ?) WHERE id=? AND status='queued'",
                   (worker_id, now(), now(), row['id']))
        db.execute('COMMIT')
        return _loads(row['spec'], None)
    except sqlite3.OperationalError:
        try:
            db.execute('ROLLBACK')
        except sqlite3.OperationalError:
            pass
        return None
    finally:
        db.close()


def heartbeat(id, ws=None):
    with connect(ws) as db:
        db.execute('UPDATE audits SET heartbeat=? WHERE id=?', (now(), id))


def queue_stats(ws=None):
    with connect(ws) as db:
        rows = db.execute("SELECT status, COUNT(*) c FROM audits WHERE status IN ('queued','running') GROUP BY status").fetchall()
        workers = [dict(r) for r in db.execute("SELECT worker, MAX(heartbeat) last FROM audits WHERE worker IS NOT NULL GROUP BY worker ORDER BY last DESC LIMIT 20")]
    return {**{r['status']: r['c'] for r in rows}, 'workers': workers}


def _delete_audit_rows(db, id):
    for table in ('findings', 'finding_events', 'audit_events', 'remediations'):
        db.execute(f'DELETE FROM {table} WHERE audit_id=?', (id,))
    return db.execute('DELETE FROM audits WHERE id=?', (id,)).rowcount


def delete(id, ws=None):
    with connect(ws) as db:
        row = db.execute("SELECT status FROM audits WHERE id=?", (id,)).fetchone()
        if not row or row['status'] not in ('completed', 'failed', 'cancelled'):
            return 0
        return _delete_audit_rows(db, id)


def expired_audits(days: int, ws=None):
    limit = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
    with connect(ws) as db:
        return [r['id'] for r in db.execute("SELECT id FROM audits WHERE created < ? AND status IN ('completed','failed','cancelled')", (limit,))]


# ---------------------------------------------------------------- eventos

def add_event(audit_id, kind, message, stage=None, agent=None, data=None, ws=None):
    with connect(ws) as db:
        db.execute('INSERT INTO audit_events (audit_id, at, kind, stage, agent, message, data) VALUES (?,?,?,?,?,?,?)',
                   (audit_id, now(), kind, stage, agent, message[:2000], _dumps(data) if data is not None else None))


def events(audit_id, after=0, limit=500, ws=None):
    with connect(ws) as db:
        rows = db.execute('SELECT * FROM audit_events WHERE audit_id=? AND id>? ORDER BY id LIMIT ?', (audit_id, after, limit)).fetchall()
    return [{**dict(r), 'data': _loads(r['data'], None)} for r in rows]


def recent_events(limit=30, ws=None):
    with connect(ws) as db:
        rows = db.execute('SELECT e.*, a.source FROM audit_events e LEFT JOIN audits a ON a.id=e.audit_id WHERE e.kind IN (?,?,?,?) ORDER BY e.id DESC LIMIT ?',
                          ('audit', 'finding', 'tool', 'error', limit)).fetchall()
    return [{**dict(r), 'data': _loads(r['data'], None)} for r in rows]


def agent_activity(agent_name, limit=50, ws=None):
    with connect(ws) as db:
        rows = db.execute('SELECT e.*, a.source FROM audit_events e LEFT JOIN audits a ON a.id=e.audit_id WHERE e.agent=? ORDER BY e.id DESC LIMIT ?', (agent_name, limit)).fetchall()
    return [{**dict(r), 'data': _loads(r['data'], None)} for r in rows]


# ---------------------------------------------------------------- estados dos achados

def get_finding(audit_id, finding_id, ws=None):
    with connect(ws) as db:
        row = db.execute('SELECT * FROM findings WHERE audit_id=? AND id=?', (audit_id, finding_id)).fetchone()
        if not row:
            return None
        item = _finding_row(row)
        item['history'] = [dict(r) for r in db.execute('SELECT * FROM finding_events WHERE audit_id=? AND finding_id=? ORDER BY id', (audit_id, finding_id))]
        return item


def set_finding_status(audit_id, finding_id, status, note='', actor='local', ws=None):
    if status not in VALIDATION_STATES:
        raise ValueError('Estado de validação inválido.')
    if status in NOTE_REQUIRED and len(note.strip()) < 5:
        raise ValueError('Informe uma justificativa (mínimo 5 caracteres) para este estado.')
    with connect(ws) as db:
        row = db.execute('SELECT status, data FROM findings WHERE audit_id=? AND id=?', (audit_id, finding_id)).fetchone()
        if not row:
            return None
        data = _loads(row['data'], {})
        data['status'] = status
        db.execute('UPDATE findings SET status=?, data=? WHERE audit_id=? AND id=?', (status, _dumps(data), audit_id, finding_id))
        db.execute('INSERT INTO finding_events (audit_id, finding_id, at, from_status, to_status, note, actor) VALUES (?,?,?,?,?,?,?)',
                   (audit_id, finding_id, now(), row['status'], status, note.strip()[:2000], actor))
    return get_finding(audit_id, finding_id, ws)


def search_findings(q='', severity=None, status=None, confidence=None, category=None, scanner=None, cwe=None, audit_id=None,
                    project_id=None, latest_only=True, sort='severity', page=1, page_size=50, ws=None):
    where, params = [], []
    if audit_id:
        where.append('f.audit_id=?'); params.append(audit_id)
    elif latest_only:
        # Somente a auditoria concluída mais recente de cada projeto/origem.
        where.append('''f.audit_id IN (SELECT id FROM audits a1 WHERE a1.status='completed' AND a1.created = (
                         SELECT MAX(a2.created) FROM audits a2 WHERE a2.status='completed' AND COALESCE(a2.project_id, a2.id)=COALESCE(a1.project_id, a1.id)))''')
    for col, val in (('f.severity', severity), ('f.status', status), ('f.confidence', confidence), ('f.category', category), ('f.scanner', scanner), ('f.cwe', cwe), ('a.project_id', project_id)):
        if val:
            values = val if isinstance(val, (list, tuple)) else [v for v in str(val).split(',') if v]
            where.append(f'{col} IN ({",".join("?" * len(values))})'); params.extend(values)
    if q:
        where.append('(f.title LIKE ? OR f.file LIKE ? OR f.rule LIKE ? OR f.cwe LIKE ? OR f.cve LIKE ?)')
        like = f'%{q[:100]}%'; params.extend([like] * 5)
    clause = ('WHERE ' + ' AND '.join(where)) if where else ''
    order = {
        'severity': "CASE f.severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 3 ELSE 4 END, f.file, f.line",
        'file': 'f.file, f.line', 'newest': 'f.created DESC', 'confidence': "CASE f.confidence WHEN 'HIGH' THEN 0 WHEN 'MEDIUM' THEN 1 ELSE 2 END",
        'status': 'f.status',
    }.get(sort, 'f.file')
    page = max(1, int(page)); page_size = min(200, max(1, int(page_size)))
    with connect(ws) as db:
        total = db.execute(f'SELECT COUNT(*) c FROM findings f JOIN audits a ON a.id=f.audit_id {clause}', params).fetchone()['c']
        rows = db.execute(f'SELECT f.*, a.source, a.project_id FROM findings f JOIN audits a ON a.id=f.audit_id {clause} ORDER BY {order} LIMIT ? OFFSET ?',
                          params + [page_size, (page - 1) * page_size]).fetchall()
        facets = {}
        for col in ('severity', 'status', 'confidence', 'category', 'scanner'):
            facets[col] = {r['k']: r['c'] for r in db.execute(f'SELECT f.{col} k, COUNT(*) c FROM findings f JOIN audits a ON a.id=f.audit_id {clause} GROUP BY f.{col}', params)}
    items = []
    for r in rows:
        item = _finding_row(r)
        item['source'] = r['source']; item['project_id'] = r['project_id']
        items.append(item)
    return {'items': items, 'total': total, 'page': page, 'page_size': page_size, 'facets': facets}


def open_finding_stats(ws=None):
    """Estatísticas sobre a auditoria concluída mais recente de cada projeto/origem."""
    data = search_findings(page_size=1, ws=ws)
    with connect(ws) as db:
        fixed = db.execute("SELECT COUNT(*) c FROM findings WHERE status='FIXED'").fetchone()['c']
        open_by_sev = {s: 0 for s in SEVERITIES}
        rows = db.execute('''SELECT severity, status, COUNT(*) c FROM findings WHERE audit_id IN (
            SELECT id FROM audits a1 WHERE a1.status='completed' AND a1.created = (SELECT MAX(a2.created) FROM audits a2 WHERE a2.status='completed'
            AND COALESCE(a2.project_id,a2.id)=COALESCE(a1.project_id,a1.id))) GROUP BY severity, status''').fetchall()
    for r in rows:
        if r['status'] in OPEN_STATES and r['severity'] in open_by_sev:
            open_by_sev[r['severity']] += r['c']
    return {'open_by_severity': open_by_sev, 'open_total': sum(open_by_sev.values()), 'fixed_total': fixed, 'facets': data['facets']}


# ---------------------------------------------------------------- correções

def save_remediation(audit_id, finding_id, file, patch, rationale, impact='', tests='', reinspection=None, ws=None):
    rid = uuid4().hex
    with connect(ws) as db:
        db.execute('INSERT INTO remediations (id,audit_id,finding_id,created,status,file,patch,rationale,impact,tests,reinspection) VALUES (?,?,?,?,?,?,?,?,?,?,?)',
                   (rid, audit_id, finding_id, now(), 'PROPOSED', file, patch, rationale, impact, tests, _dumps(reinspection) if reinspection is not None else None))
    return get_remediation(rid, ws)


def get_remediation(rid, ws=None):
    with connect(ws) as db:
        row = db.execute('SELECT * FROM remediations WHERE id=?', (rid,)).fetchone()
    if not row:
        return None
    item = dict(row); item['reinspection'] = _loads(item['reinspection'], None)
    return item


def list_remediations(audit_id=None, ws=None):
    with connect(ws) as db:
        if audit_id:
            rows = db.execute('SELECT * FROM remediations WHERE audit_id=? ORDER BY created DESC', (audit_id,)).fetchall()
        else:
            rows = db.execute('SELECT * FROM remediations ORDER BY created DESC LIMIT 200').fetchall()
    return [{**dict(r), 'reinspection': _loads(r['reinspection'], None)} for r in rows]


def decide_remediation(rid, status, note='', ws=None):
    if status not in {'APPROVED', 'REJECTED'}:
        raise ValueError('Decisão inválida.')
    with connect(ws) as db:
        n = db.execute("UPDATE remediations SET status=?, decided_at=?, note=? WHERE id=? AND status='PROPOSED'", (status, now(), note[:2000], rid)).rowcount
    return get_remediation(rid, ws) if n else None


# ---------------------------------------------------------------- agendamentos e notificações

def create_schedule(project_id, interval_hours, profile, ws=None):
    sid = uuid4().hex
    nxt = (datetime.now(timezone.utc) + timedelta(hours=interval_hours)).isoformat()
    with connect(ws) as db:
        db.execute('INSERT INTO schedules VALUES (?,?,?,?,1,NULL,?,?)', (sid, project_id, interval_hours, profile, nxt, now()))
    return sid


def list_schedules(ws=None):
    with connect(ws) as db:
        return [dict(r) for r in db.execute('SELECT s.*, p.name project_name FROM schedules s JOIN projects p ON p.id=s.project_id ORDER BY s.next_run')]


def due_schedules(ws=None):
    with connect(ws) as db:
        return [dict(r) for r in db.execute('SELECT * FROM schedules WHERE enabled=1 AND next_run<=?', (now(),))]


def mark_schedule_run(sid, interval_hours, ws=None):
    nxt = (datetime.now(timezone.utc) + timedelta(hours=interval_hours)).isoformat()
    with connect(ws) as db:
        db.execute('UPDATE schedules SET last_run=?, next_run=? WHERE id=?', (now(), nxt, sid))


def update_schedule(sid, enabled=None, ws=None):
    with connect(ws) as db:
        if enabled is not None:
            db.execute('UPDATE schedules SET enabled=? WHERE id=?', (1 if enabled else 0, sid))


def delete_schedule(sid, ws=None):
    with connect(ws) as db:
        return db.execute('DELETE FROM schedules WHERE id=?', (sid,)).rowcount


def notify(level, title, message, link=None, ws=None):
    with connect(ws) as db:
        db.execute('INSERT INTO notifications (at, level, title, message, link) VALUES (?,?,?,?,?)', (now(), level, title[:200], message[:1000], link))


def list_notifications(limit=50, ws=None):
    with connect(ws) as db:
        return [dict(r) for r in db.execute('SELECT * FROM notifications ORDER BY id DESC LIMIT ?', (limit,))]


def mark_notifications_read(ws=None):
    with connect(ws) as db:
        db.execute('UPDATE notifications SET read=1')


# ---------------------------------------------------------------- uso de IA

def record_ai_usage(provider, model, purpose, prompt_tokens, completion_tokens, estimated=False, audit_id=None, ws=None):
    with connect(ws) as db:
        db.execute('INSERT INTO ai_usage (at, provider, model, purpose, audit_id, prompt_tokens, completion_tokens, estimated) VALUES (?,?,?,?,?,?,?,?)',
                   (now(), provider, model, purpose, audit_id, int(prompt_tokens), int(completion_tokens), 1 if estimated else 0))


def ai_usage_summary(ws=None):
    since = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
    with connect(ws) as db:
        day = db.execute('SELECT COALESCE(SUM(prompt_tokens+completion_tokens),0) t FROM ai_usage WHERE at>=?', (since,)).fetchone()['t']
        total = db.execute('SELECT COALESCE(SUM(prompt_tokens+completion_tokens),0) t, COUNT(*) n FROM ai_usage').fetchone()
        by = [dict(r) for r in db.execute('SELECT provider, model, purpose, SUM(prompt_tokens) prompt, SUM(completion_tokens) completion, COUNT(*) calls FROM ai_usage GROUP BY provider, model, purpose')]
    return {'tokens_last_24h': day, 'tokens_total': total['t'], 'calls': total['n'], 'breakdown': by}
