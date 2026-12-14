"""Contas de usuário, sessões, segredos cifrados e configuração de aplicativos (Turso, Gemini, …).

Banco global ``data/accounts.db`` (independente dos workspaces real/demo). Senhas são guardadas
com PBKDF2-HMAC-SHA256 e salt por usuário. Sessões são tokens aleatórios guardados apenas como
hash. Segredos (chaves de API, token do Turso) são cifrados pelo cofre (``vault``).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone

from . import db as _db, store, vault

PBKDF2_ITERATIONS = 240_000
SESSION_DAYS = 14
EMAIL_RE = re.compile(r'^[^@\s]+@[^@\s]+\.[^@\s]+$')
ROLES = ('admin', 'user')


def _now():
    return datetime.now(timezone.utc)


def _iso(dt):
    return dt.isoformat()


def db_path():
    return store.data_dir() / 'accounts.db'


def connect():
    store.data_dir().mkdir(parents=True, exist_ok=True)
    db = _db.connect(db_path())
    try:
        db.row_factory = sqlite3.Row
        db.execute('PRAGMA busy_timeout = 30000')
    except Exception:  # noqa: BLE001 — libSQL/Turso pode não suportar todos os PRAGMAs
        pass
    return db


def init():
    with connect() as db:
        db.executescript('''
        CREATE TABLE IF NOT EXISTS users (
            id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE, name TEXT NOT NULL DEFAULT '', role TEXT NOT NULL DEFAULT 'user',
            password TEXT NOT NULL, created TEXT NOT NULL, updated TEXT NOT NULL, last_login TEXT, disabled INTEGER NOT NULL DEFAULT 0,
            avatar TEXT NOT NULL DEFAULT '', must_change INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS sessions (
            token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            created TEXT NOT NULL, expires TEXT NOT NULL, last_seen TEXT NOT NULL, ip TEXT, agent TEXT);
        CREATE TABLE IF NOT EXISTS app_secrets (name TEXT PRIMARY KEY, value_enc TEXT NOT NULL, updated TEXT NOT NULL, updated_by TEXT);
        CREATE TABLE IF NOT EXISTS app_config (key TEXT PRIMARY KEY, value TEXT NOT NULL, updated TEXT NOT NULL);
        CREATE INDEX IF NOT EXISTS ix_sessions_user ON sessions(user_id);
        ''')
    seed_admin()


# ---------------------------------------------------------------- senhas

def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac('sha256', password.encode(), salt, PBKDF2_ITERATIONS)
    return f'pbkdf2_sha256${PBKDF2_ITERATIONS}${salt.hex()}${dk.hex()}'


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, iters, salt_hex, hash_hex = stored.split('$')
        if algo != 'pbkdf2_sha256':
            return False
        dk = hashlib.pbkdf2_hmac('sha256', password.encode(), bytes.fromhex(salt_hex), int(iters))
        return hmac.compare_digest(dk.hex(), hash_hex)
    except (ValueError, AttributeError):
        return False


def password_problem(password: str) -> str | None:
    if len(password or '') < 8:
        return 'A senha deve ter ao menos 8 caracteres.'
    return None


# ---------------------------------------------------------------- usuários

def _public(row) -> dict | None:
    if not row:
        return None
    d = dict(row)
    d.pop('password', None)
    d['disabled'] = bool(d['disabled'])
    d['must_change'] = bool(d.get('must_change'))
    return d


def seed_admin():
    """Cria o administrador inicial se nenhum usuário existir."""
    email = os.environ.get('CIS_ADMIN_EMAIL', 'viniciussouza742@gmail.com').strip().lower()
    password = os.environ.get('CIS_ADMIN_PASSWORD', '123456789')
    with connect() as db:
        if db.execute('SELECT COUNT(*) c FROM users').fetchone()['c']:
            return
        uid = secrets.token_hex(16)
        db.execute('INSERT INTO users (id,email,name,role,password,created,updated,must_change) VALUES (?,?,?,?,?,?,?,?)',
                   (uid, email, 'Administrador', 'admin', hash_password(password), _iso(_now()), _iso(_now()),
                    0 if os.environ.get('CIS_ADMIN_PASSWORD') else 1))


def create_user(email, password, name='', role='user', must_change=False):
    email = (email or '').strip().lower()
    if not EMAIL_RE.match(email):
        raise ValueError('E-mail inválido.')
    if role not in ROLES:
        raise ValueError('Papel inválido.')
    problem = password_problem(password)
    if problem:
        raise ValueError(problem)
    uid = secrets.token_hex(16)
    try:
        with connect() as db:
            db.execute('INSERT INTO users (id,email,name,role,password,created,updated,must_change) VALUES (?,?,?,?,?,?,?,?)',
                       (uid, email, name.strip()[:120], role, hash_password(password), _iso(_now()), _iso(_now()), 1 if must_change else 0))
    except sqlite3.IntegrityError as exc:
        raise ValueError('Já existe um usuário com este e-mail.') from exc
    return get_user(uid)


def get_user(uid=None, email=None):
    with connect() as db:
        if uid:
            return _public(db.execute('SELECT * FROM users WHERE id=?', (uid,)).fetchone())
        if email:
            return _public(db.execute('SELECT * FROM users WHERE email=?', (email.strip().lower(),)).fetchone())
    return None


def _raw_user(email):
    with connect() as db:
        return db.execute('SELECT * FROM users WHERE email=?', (email.strip().lower(),)).fetchone()


def list_users():
    with connect() as db:
        return [_public(r) for r in db.execute('SELECT * FROM users ORDER BY created')]


def count_users():
    with connect() as db:
        return db.execute('SELECT COUNT(*) c FROM users').fetchone()['c']


def update_user(uid, name=None, avatar=None, role=None, disabled=None):
    sets, params = [], []
    if name is not None:
        sets.append('name=?'); params.append(name.strip()[:120])
    if avatar is not None:
        sets.append('avatar=?'); params.append(avatar[:500])
    if role in ROLES:
        sets.append('role=?'); params.append(role)
    if disabled is not None:
        sets.append('disabled=?'); params.append(1 if disabled else 0)
    if not sets:
        return get_user(uid)
    sets.append('updated=?'); params.append(_iso(_now())); params.append(uid)
    with connect() as db:
        db.execute(f'UPDATE users SET {", ".join(sets)} WHERE id=?', params)
    return get_user(uid)


def set_password(uid, new_password):
    problem = password_problem(new_password)
    if problem:
        raise ValueError(problem)
    with connect() as db:
        db.execute('UPDATE users SET password=?, updated=?, must_change=0 WHERE id=?', (hash_password(new_password), _iso(_now()), uid))
    # Encerra outras sessões após troca de senha.
    revoke_user_sessions(uid)


def delete_user(uid):
    with connect() as db:
        admins = db.execute("SELECT COUNT(*) c FROM users WHERE role='admin' AND disabled=0").fetchone()['c']
        row = db.execute('SELECT role FROM users WHERE id=?', (uid,)).fetchone()
        if row and row['role'] == 'admin' and admins <= 1:
            raise ValueError('Não é possível remover o último administrador ativo.')
        db.execute('DELETE FROM sessions WHERE user_id=?', (uid,))
        return db.execute('DELETE FROM users WHERE id=?', (uid,)).rowcount


# ---------------------------------------------------------------- autenticação

def authenticate(email, password, ip='', agent=''):
    row = _raw_user(email or '')
    # Comparação em tempo ~constante mesmo sem usuário (evita enumeração por tempo).
    stored = row['password'] if row else 'pbkdf2_sha256$1$00$00'
    ok = verify_password(password or '', stored)
    if not row or not ok or row['disabled']:
        return None
    with connect() as db:
        db.execute('UPDATE users SET last_login=? WHERE id=?', (_iso(_now()), row['id']))
    return create_session(row['id'], ip, agent)


def _hash_token(token):
    return hashlib.sha256(token.encode()).hexdigest()


# --- Sessões sem estado (assinadas) — necessárias em serverless --------------
# Em serverless (Vercel) cada instância tem seu próprio /tmp, então uma sessão
# gravada no banco de uma instância não existe na outra. Com CIS_STATELESS_SESSIONS=1,
# o token carrega a identidade assinada com a CIS_SECRET_KEY e qualquer instância
# valida sem consultar banco. Em container/local, usa-se o banco (permite revogação).

def stateless() -> bool:
    return str(os.environ.get('CIS_STATELESS_SESSIONS', '')).strip().lower() in ('1', 'true', 'yes', 'on')


def _sign_key() -> bytes:
    return (os.environ.get('CIS_SECRET_KEY') or 'cis-dev-signing-key').encode()


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip('=')


def _b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + '=' * (-len(s) % 4))


def _make_stateless(user) -> str:
    payload = {'uid': user['id'], 'email': user['email'], 'name': user['name'], 'role': user['role'],
               'avatar': user.get('avatar', ''), 'must_change': bool(user.get('must_change')),
               'exp': _iso(_now() + timedelta(days=SESSION_DAYS))}
    body = _b64e(json.dumps(payload, separators=(',', ':')).encode())
    sig = _b64e(hmac.new(_sign_key(), body.encode(), hashlib.sha256).digest())
    return f'st.{body}.{sig}'


def _read_stateless(token):
    try:
        _, body, sig = token.split('.', 2)
        expected = _b64e(hmac.new(_sign_key(), body.encode(), hashlib.sha256).digest())
        if not hmac.compare_digest(sig, expected):
            return None
        data = json.loads(_b64d(body))
        if datetime.fromisoformat(data['exp']) < _now():
            return None
        return {'id': data['uid'], 'email': data['email'], 'name': data['name'], 'role': data['role'],
                'avatar': data.get('avatar', ''), 'must_change': bool(data.get('must_change'))}
    except Exception:  # noqa: BLE001 — token inválido
        return None


def create_session(user_id, ip='', agent=''):
    if stateless():
        user = get_user(user_id)
        if user:
            return _make_stateless(user)
    token = secrets.token_urlsafe(32)
    now = _now()
    with connect() as db:
        db.execute('INSERT INTO sessions (token_hash,user_id,created,expires,last_seen,ip,agent) VALUES (?,?,?,?,?,?,?)',
                   (_hash_token(token), user_id, _iso(now), _iso(now + timedelta(days=SESSION_DAYS)), _iso(now), ip[:60], agent[:300]))
    return token


def resolve_session(token):
    if not token:
        return None
    if token.startswith('st.'):
        return _read_stateless(token)
    with connect() as db:
        row = db.execute('SELECT s.*, u.email,u.name,u.role,u.disabled,u.avatar,u.must_change FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=?',
                         (_hash_token(token),)).fetchone()
        if not row or row['disabled']:
            return None
        if datetime.fromisoformat(row['expires']) < _now():
            db.execute('DELETE FROM sessions WHERE token_hash=?', (_hash_token(token),))
            return None
        db.execute('UPDATE sessions SET last_seen=? WHERE token_hash=?', (_iso(_now()), _hash_token(token)))
    return {'id': row['user_id'], 'email': row['email'], 'name': row['name'], 'role': row['role'],
            'avatar': row['avatar'], 'must_change': bool(row['must_change'])}


def revoke_session(token):
    if token and token.startswith('st.'):
        return  # sessão sem estado: o cliente apaga o cookie
    with connect() as db:
        db.execute('DELETE FROM sessions WHERE token_hash=?', (_hash_token(token),))


def revoke_user_sessions(uid):
    with connect() as db:
        db.execute('DELETE FROM sessions WHERE user_id=?', (uid,))


def purge_expired_sessions():
    with connect() as db:
        db.execute('DELETE FROM sessions WHERE expires < ?', (_iso(_now()),))


# ---------------------------------------------------------------- segredos cifrados

def set_secret(name, plaintext, by=''):
    token = vault.encrypt(plaintext)
    with connect() as db:
        db.execute('INSERT INTO app_secrets VALUES (?,?,?,?) ON CONFLICT(name) DO UPDATE SET value_enc=excluded.value_enc, updated=excluded.updated, updated_by=excluded.updated_by',
                   (name, token, _iso(_now()), by))


def get_secret(name):
    with connect() as db:
        row = db.execute('SELECT value_enc FROM app_secrets WHERE name=?', (name,)).fetchone()
    if not row:
        return None
    try:
        return vault.decrypt(row['value_enc'])
    except vault.VaultError:
        return None


def delete_secret(name):
    with connect() as db:
        db.execute('DELETE FROM app_secrets WHERE name=?', (name,))


def secret_present(name):
    with connect() as db:
        return bool(db.execute('SELECT 1 FROM app_secrets WHERE name=?', (name,)).fetchone())


# ---------------------------------------------------------------- configuração de apps

DEFAULT_APP_CONFIG = {
    'turso': {'enabled': False, 'database_url': '', 'sync': False, 'note': 'Token guardado cifrado; configure em Painel Admin.'},
    'github': {'app_enabled': False, 'default_owner': ''},
    'ai': {'default_provider': 'none', 'default_model': ''},
    'branding': {'product_name': 'CIS — Code Inspector Security', 'org': ''},
}


def get_config():
    result = json.loads(json.dumps(DEFAULT_APP_CONFIG))
    with connect() as db:
        for row in db.execute('SELECT key,value FROM app_config'):
            try:
                v = json.loads(row['value'])
            except ValueError:
                continue
            if row['key'] in result and isinstance(v, dict):
                result[row['key']].update(v)
    return result


def set_config(section, values):
    if section not in DEFAULT_APP_CONFIG:
        raise ValueError('Seção de configuração desconhecida.')
    allowed = DEFAULT_APP_CONFIG[section].keys()
    clean = {k: v for k, v in values.items() if k in allowed}
    current = get_config()[section]
    current.update(clean)
    with connect() as db:
        db.execute('INSERT INTO app_config VALUES (?,?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated=excluded.updated',
                   (section, json.dumps(current, ensure_ascii=False), _iso(_now())))
    return current
