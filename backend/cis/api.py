"""API REST do CIS (FastAPI).

Proteções do modo local: TrustedHost, cabeçalho ``X-CIS-Local`` e verificação de
origem em operações de escrita (mitiga CSRF/DNS rebinding), CSP restritiva,
cabeçalhos de segurança, IDs validados antes de compor caminhos, leitura de
snapshots confinada ao diretório da auditoria e mascaramento de segredos.
O serviço é monousuário e deve ser vinculado a 127.0.0.1.
"""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import os
import re
import shutil
from contextlib import asynccontextmanager
from pathlib import Path, PurePosixPath
from typing import Optional
from uuid import uuid4

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.middleware.trustedhost import TrustedHostMiddleware

from . import accounts, ai, cloud_config, config, demo, reports, store, vault
from .agents import AGENTS, PROFILES, profile_plan
from .architecture import symbols
from .engine import STAGES
from .gate import evaluate
from .jobs import JobManager, QueueFull, Scheduler, enqueue, snapshot_dir
from .masking import mask_lines
from .models import STATE_LABELS, VALIDATION_STATES
from .remediation import propose, reinspect, supports
from .scanners import rule_catalog, secret_lines
from .sources import SourceError, archive_url, validate_ref
from .tools import ADAPTERS, catalog

ID = re.compile(r'[0-9a-f]{32}\Z')
FID = re.compile(r'[0-9a-f]{20}\Z')
manager = JobManager()
scheduler = None
CSP = ("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; "
       "connect-src 'self'; worker-src 'self' blob:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'")
COOKIE = 'cis_session'
# Rotas da API acessíveis sem sessão.
# Bootstrap do banco na nuvem: aplica credenciais do cloud.json ao ambiente ANTES
# de qualquer conexão (resolve o EXE "esquecer" o Turso). Env real (Vercel) vence.
cloud_config.apply_to_env()

PUBLIC_API = {'/api/health', '/api/auth/login', '/api/auth/register', '/api/auth/me', '/api/auth/logout', '/api/webhooks/github', '/api/bootstrap', '/api/system/selftest'}


def current_user(request: Request):
    return getattr(request.state, 'user', None)


def require_user(request: Request):
    user = current_user(request)
    if not user:
        raise HTTPException(401, 'Autenticação necessária.')
    return user


def require_admin(request: Request):
    user = require_user(request)
    if user.get('role') != 'admin':
        raise HTTPException(403, 'Acesso restrito ao administrador.')
    return user


def _enqueue_project(project, profile, trigger, ref=None):
    aid = uuid4().hex
    ref = ref or project.get('default_ref') or ''
    store.create(aid, project['source_url'], 'repo', project['id'], ref, profile, {'profile': profile, **(project.get('config') or {}).get('scan', {})}, trigger)
    try:
        enqueue({'audit_id': aid, 'ws': store.workspace.get(), 'kind': 'repo', 'url': project['source_url'], 'ref': ref, 'source': project['source_url'],
                        'options': {'profile': profile}})
    except QueueFull:
        store.update(aid, 'failed', error='Fila ocupada no momento do disparo.')
        raise
    return aid


@asynccontextmanager
async def lifespan(app):
    global scheduler, manager
    try:
        store.init_all()
        accounts.init()
    except Exception:  # noqa: BLE001 — em serverless, não deixar a inicialização derrubar a API
        pass
    manager = JobManager()
    if config.EMBEDDED_WORKER:
        manager.start()  # com CIS_EMBEDDED_WORKER=0 a API só publica na fila; workers rodam em `python -m cis.worker`
    scheduler = Scheduler(_enqueue_project)
    if config.EMBEDDED_WORKER:
        scheduler.start()  # em implantações escaláveis, um único worker roda com --with-scheduler
    try:
        yield
    finally:
        scheduler.stop()
        manager.stop()


app = FastAPI(title='CIS — Code Inspector Security', version=config.VERSION, lifespan=lifespan,
              description='Plataforma local de auditoria defensiva de código. Resultados exigem validação humana.')
app.add_middleware(TrustedHostMiddleware, allowed_hosts=config.ALLOWED_HOSTS)


class WorkspaceMiddleware:
    """Seleciona o workspace (real/demo) por cabeçalho ou parâmetro ``ws`` (necessário para SSE)."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope['type'] != 'http':
            return await self.app(scope, receive, send)
        headers = dict(scope.get('headers') or [])
        ws = headers.get(b'x-cis-workspace', b'').decode() or ''
        if not ws:
            qs = scope.get('query_string', b'').decode()
            m = re.search(r'(?:^|&)ws=(real|demo)(?:&|$)', qs)
            ws = m.group(1) if m else 'real'
        token = store.workspace.set(ws if ws in store.WORKSPACES else 'real')
        try:
            await self.app(scope, receive, send)
        finally:
            store.workspace.reset(token)


@app.middleware('http')
async def protect(request: Request, call_next):
    path = request.url.path
    if path.startswith('/api/') and request.method not in {'GET', 'HEAD', 'OPTIONS'} and path != '/api/webhooks/github':
        if request.headers.get('X-CIS-Local') != '1' or request.headers.get('sec-fetch-site') == 'cross-site':
            return JSONResponse({'detail': 'Requisição local obrigatória.'}, status_code=403)
        origin = request.headers.get('origin')
        if origin and origin != f'{request.url.scheme}://{request.headers.get("host")}':
            return JSONResponse({'detail': 'Origem não autorizada.'}, status_code=403)
    # Resolve a sessão (cookie) e aplica o gate de autenticação.
    request.state.user = None
    tok = request.cookies.get(COOKIE)
    if tok:
        try:
            request.state.user = await run_in_threadpool(accounts.resolve_session, tok)
        except Exception:  # noqa: BLE001 — banco de contas indisponível não deve derrubar a API
            request.state.user = None
    if config.REQUIRE_AUTH and path.startswith('/api/') and path not in PUBLIC_API and not request.state.user:
        return JSONResponse({'detail': 'Autenticação necessária.'}, status_code=401)
    response = await call_next(request)
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['Referrer-Policy'] = 'no-referrer'
    response.headers['Permissions-Policy'] = 'camera=(), microphone=(), geolocation=()'
    response.headers['Cross-Origin-Opener-Policy'] = 'same-origin'
    if path.startswith('/api/'):
        response.headers['Cache-Control'] = 'no-store'
    if not path.startswith('/api/') and 'Content-Security-Policy' not in response.headers:
        response.headers['Content-Security-Policy'] = CSP
    return response


app.add_middleware(WorkspaceMiddleware)


# ------------------------------------------------------------------ utilitários

def _aid(audit_id):
    if not ID.fullmatch(audit_id or ''):
        raise HTTPException(404, 'Auditoria não encontrada.')
    return audit_id


def _audit(audit_id, completed=False):
    row = store.get(_aid(audit_id))
    if not row:
        raise HTTPException(404, 'Auditoria não encontrada.')
    if completed and row['status'] != 'completed':
        raise HTTPException(409, 'Auditoria não concluída.')
    row['workspace'] = store.workspace.get()
    return row


def _submit(spec):
    try:
        enqueue(spec)
    except QueueFull as exc:
        store.update(spec['audit_id'], 'failed', error=str(exc))
        if spec.get('upload'):
            Path(spec['upload']).unlink(missing_ok=True)
        raise HTTPException(429, str(exc)) from exc


def _options(profile, agents, scanners, allow_network):
    if profile not in PROFILES:
        raise HTTPException(400, 'Perfil de auditoria inválido.')
    plan = profile_plan(profile, agents, scanners)
    return {'profile': profile, 'agents': plan['detection_agents'] if agents else None, 'scanners': plan['scanners'] if scanners is not None else None,
            'allow_network': bool(allow_network)}


# ------------------------------------------------------------------ autenticação e contas

class LoginIn(BaseModel):
    email: str = Field(max_length=200)
    password: str = Field(max_length=200)


class RegisterIn(BaseModel):
    email: str = Field(max_length=200)
    password: str = Field(min_length=8, max_length=200)
    name: str = Field('', max_length=120)


class ProfileIn(BaseModel):
    name: Optional[str] = Field(None, max_length=120)
    avatar: Optional[str] = Field(None, max_length=500)


class PasswordIn(BaseModel):
    current_password: str = Field('', max_length=200)
    new_password: str = Field(min_length=8, max_length=200)


def _set_session_cookie(response, token):
    response.set_cookie(COOKIE, token, httponly=True, samesite='lax', secure=config.COOKIE_SECURE,
                        max_age=accounts.SESSION_DAYS * 86400, path='/')


@app.get('/api/bootstrap')
def bootstrap(request: Request):
    """Estado inicial para a tela de login/app: se há admin, se permite cadastro e o usuário atual."""
    try:
        users_exist = accounts.count_users() > 0
        branding = accounts.get_config()['branding']
    except Exception:  # noqa: BLE001 — banco indisponível não pode travar a tela de login
        users_exist, branding = True, {'product_name': 'CIS — Code Inspector Security', 'org': ''}
    return {'users_exist': users_exist, 'allow_register': config.ALLOW_SELF_REGISTER,
            'require_auth': config.REQUIRE_AUTH, 'vault': vault.available(), 'version': config.VERSION,
            'branding': branding, 'user': current_user(request)}


@app.post('/api/auth/login')
def login(body: LoginIn, request: Request):
    token = accounts.authenticate(body.email, body.password, ip=(request.client.host if request.client else ''),
                                  agent=request.headers.get('user-agent', ''))
    if not token:
        raise HTTPException(401, 'E-mail ou senha inválidos.')
    user = accounts.resolve_session(token)
    resp = JSONResponse({'user': user})
    _set_session_cookie(resp, token)
    return resp


@app.post('/api/auth/register', status_code=201)
def register(body: RegisterIn, request: Request):
    if not config.ALLOW_SELF_REGISTER:
        raise HTTPException(403, 'Cadastro público desativado. Peça a um administrador para criar sua conta.')
    try:
        # Primeiro usuário cadastrado vira admin se nenhum existir (instalação nova).
        role = 'admin' if accounts.count_users() == 0 else 'user'
        accounts.create_user(body.email, body.password, body.name, role)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    token = accounts.authenticate(body.email, body.password)
    resp = JSONResponse({'user': accounts.resolve_session(token)}, status_code=201)
    _set_session_cookie(resp, token)
    return resp


@app.post('/api/auth/logout')
def logout(request: Request):
    tok = request.cookies.get(COOKIE)
    if tok:
        accounts.revoke_session(tok)
    resp = JSONResponse({'ok': True})
    resp.delete_cookie(COOKIE, path='/')
    return resp


@app.get('/api/auth/me')
def me(request: Request):
    user = current_user(request)
    if not user:
        return {'user': None}
    full = accounts.get_user(user['id'])
    return {'user': full}


@app.patch('/api/auth/me')
def update_me(body: ProfileIn, request: Request):
    user = require_user(request)
    return accounts.update_user(user['id'], name=body.name, avatar=body.avatar)


@app.post('/api/auth/password')
def change_password(body: PasswordIn, request: Request):
    user = require_user(request)
    raw = accounts._raw_user(user['email'])
    if not raw or not accounts.verify_password(body.current_password, raw['password']):
        raise HTTPException(400, 'Senha atual incorreta.')
    try:
        accounts.set_password(user['id'], body.new_password)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    token = accounts.create_session(user['id'])
    resp = JSONResponse({'ok': True})
    _set_session_cookie(resp, token)
    return resp


# ------------------------------------------------------------------ administração

class AdminUserIn(BaseModel):
    email: str = Field(max_length=200)
    password: str = Field(min_length=8, max_length=200)
    name: str = Field('', max_length=120)
    role: str = Field('user', pattern='^(admin|user)$')


class AdminUserPatch(BaseModel):
    name: Optional[str] = Field(None, max_length=120)
    role: Optional[str] = Field(None, pattern='^(admin|user)$')
    disabled: Optional[bool] = None


class AdminKeyIn(BaseModel):
    provider: str
    key: str = Field(min_length=1, max_length=400)


class TursoIn(BaseModel):
    enabled: bool = False
    database_url: str = Field('', max_length=300)
    auth_token: str = Field('', max_length=2000)
    sync: bool = False


@app.get('/api/admin/users')
def admin_users(request: Request):
    require_admin(request)
    return accounts.list_users()


@app.post('/api/admin/users', status_code=201)
def admin_create_user(body: AdminUserIn, request: Request):
    require_admin(request)
    try:
        return accounts.create_user(body.email, body.password, body.name, body.role, must_change=True)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc


@app.patch('/api/admin/users/{uid}')
def admin_patch_user(uid: str, body: AdminUserPatch, request: Request):
    admin = require_admin(request)
    if uid == admin['id'] and (body.role == 'user' or body.disabled):
        raise HTTPException(400, 'Você não pode rebaixar ou desativar a própria conta de administrador.')
    if not accounts.get_user(uid):
        raise HTTPException(404, 'Usuário não encontrado.')
    return accounts.update_user(uid, name=body.name, role=body.role, disabled=body.disabled)


@app.delete('/api/admin/users/{uid}')
def admin_delete_user(uid: str, request: Request):
    admin = require_admin(request)
    if uid == admin['id']:
        raise HTTPException(400, 'Não é possível remover a própria conta.')
    try:
        if not accounts.delete_user(uid):
            raise HTTPException(404, 'Usuário não encontrado.')
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return {'deleted': True}


@app.get('/api/admin/config')
def admin_get_config(request: Request):
    require_admin(request)
    cfg = accounts.get_config()
    providers = ai.provider_status()
    return {'config': cfg, 'providers': providers, 'vault': {'available': vault.available(), 'source': vault.source_description()},
            'turso_token_set': accounts.secret_present('turso_auth_token'),
            'secrets': {p['id']: p['key_source'] for p in providers}}


@app.put('/api/admin/config/{section}')
def admin_set_config(section: str, values: dict, request: Request):
    require_admin(request)
    try:
        return accounts.set_config(section, values)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc


@app.put('/api/admin/ai-key')
def admin_set_ai_key(body: AdminKeyIn, request: Request):
    admin = require_admin(request)
    if body.provider not in ai.PROVIDERS:
        raise HTTPException(400, 'Provedor inválido.')
    try:
        where = ai.set_key(body.provider, body.key)
    except ai.AIError as exc:
        raise HTTPException(400, str(exc)) from exc
    return {'stored': True, 'location': where}


@app.delete('/api/admin/ai-key/{provider}')
def admin_delete_ai_key(provider: str, request: Request):
    require_admin(request)
    ai.delete_key(provider)
    return {'deleted': True}


@app.put('/api/admin/turso')
def admin_turso(body: TursoIn, request: Request):
    admin = require_admin(request)
    if body.auth_token:
        if not vault.available():
            raise HTTPException(400, 'Cofre indisponível para guardar o token (instale cryptography ou defina CIS_SECRET_KEY).')
        accounts.set_secret('turso_auth_token', body.auth_token.strip(), by=admin['id'])
    cfg = accounts.set_config('turso', {'enabled': body.enabled, 'database_url': body.database_url.strip(), 'sync': body.sync})
    return {'config': cfg, 'token_set': accounts.secret_present('turso_auth_token'),
            'note': 'Credenciais do Turso guardadas cifradas. A migração de dados para o Turso será feita em etapa posterior (ver docs/SCALING.md).'}


class CloudDBIn(BaseModel):
    database_url: str = Field('', max_length=400)
    auth_token: str = Field('', max_length=4000)
    secret_key: str = Field('', max_length=400)
    enabled: bool = True
    test: bool = True  # testar a conexão antes de salvar


@app.get('/api/system/cloud')
def system_cloud_get(request: Request):
    """Status do banco na nuvem (mascarado) + backend ativo neste processo."""
    require_admin(request)
    from . import db as _db
    st = cloud_config.status()
    st['active_backend'] = 'turso' if _db.turso_ready() else 'sqlite'
    st['libsql_available'] = _db.libsql_available()
    return st


@app.put('/api/system/cloud')
def system_cloud_put(body: CloudDBIn, request: Request):
    """Grava o bootstrap do Turso (cloud.json). Exige reinício para conectar.

    As credenciais vão para um arquivo lido ANTES do banco abrir — por isso passam
    a valer no EXE sem novo cadastro. Token e secret key não são devolvidos.
    """
    require_admin(request)
    from . import db as _db
    url = body.database_url.strip()
    if not url:
        raise HTTPException(400, 'Informe a URL do banco Turso (ex.: libsql://seu-banco.turso.io).')
    if not _db.libsql_available():
        raise HTTPException(400, 'Este backend não tem a biblioteca libSQL embutida; não é possível conectar ao Turso aqui. Use um EXE/execução com libSQL.')
    token = body.auth_token.strip()
    if body.test:
        # Usa o token enviado ou, se vazio, o já salvo (para re-salvar sem redigitar).
        probe_token = token or str(cloud_config.load().get('turso_auth_token', '') or '')
        ok, err = _db.probe_turso(url, probe_token)
        if not ok:
            raise HTTPException(400, f'Não consegui conectar ao Turso: {err}')
    data = cloud_config.load()
    data['enabled'] = bool(body.enabled)
    data['turso_database_url'] = url
    if token:
        data['turso_auth_token'] = token
    if body.secret_key.strip():
        data['secret_key'] = body.secret_key.strip()
    cloud_config.save(data)
    return {'saved': True, 'restart_required': True, 'status': cloud_config.status(),
            'note': 'Credenciais salvas e conexão testada. Reinicie o CIS para passar a usar o banco na nuvem.'}


@app.delete('/api/system/cloud')
def system_cloud_delete(request: Request):
    """Desconecta o banco na nuvem (remove o cloud.json). Volta ao banco local após reinício."""
    require_admin(request)
    cloud_config.clear()
    return {'cleared': True, 'restart_required': True,
            'note': 'Banco na nuvem desconectado. Reinicie o CIS para voltar ao banco local.'}


# ------------------------------------------------------------------ sistema

@app.get('/api/health')
def health():
    try:
        q = store.queue_stats()
    except Exception:  # noqa: BLE001 — nunca derrubar o health por causa do banco
        q = {}
    return {'status': 'ok', 'mode': 'local', 'engine': 'static-triage', 'version': config.VERSION, 'workspace': store.workspace.get(), 'worker': config.WORKER_MODE,
            'embedded_worker': config.EMBEDDED_WORKER, 'queue': {'queued': q.get('queued', 0), 'running': q.get('running', 0), 'max_pending': config.MAX_QUEUE}}


@app.get('/api/system/selftest')
def selftest():
    """Autoteste público: diz exatamente onde o backend falha (sem expor segredos).

    Útil para diagnosticar o ambiente serverless. Reporta o backend de banco em uso
    e o resultado de cada etapa crítica (init, contagem, sessão, cofre)."""
    from . import db as _db
    out = {'version': config.VERSION,
           'db_backend': 'turso' if _db.turso_ready() else 'sqlite',
           'enable_turso': os.environ.get('CIS_ENABLE_TURSO', '(não definido)'),
           'data_dir': str(store.data_dir()),
           'checks': []}

    def _check(name, fn):
        try:
            fn()
            out['checks'].append({'step': name, 'ok': True})
        except Exception as exc:  # noqa: BLE001
            out['checks'].append({'step': name, 'ok': False, 'error': f'{type(exc).__name__}: {exc}'})

    _check('store_init', store.init_all)
    _check('accounts_init', accounts.init)
    _check('count_users', accounts.count_users)
    _check('queue_stats', store.queue_stats)
    _check('vault_available', vault.available)

    def _session():
        email = os.environ.get('CIS_ADMIN_EMAIL', 'viniciussouza742@gmail.com')
        user = accounts.get_user(email=email)
        if not user:
            raise RuntimeError(f'admin {email} não encontrado')
        tok = accounts.create_session(user['id'])
        if not accounts.resolve_session(tok):
            raise RuntimeError('sessão criada mas não resolvida')
        accounts.revoke_session(tok)
    _check('session_roundtrip', _session)

    out['ok'] = all(c['ok'] for c in out['checks'])
    return out


@app.get('/api/system/diagnostics')
def diagnostics():
    import platform
    import sys
    data = store.data_dir()
    usage = shutil.disk_usage(data if data.exists() else config.ROOT)
    db = store.db_path()
    return {'version': config.VERSION, 'python': sys.version.split()[0], 'platform': platform.platform(), 'worker_mode': config.WORKER_MODE,
            'queue': {**store.queue_stats(), 'max_pending': config.MAX_QUEUE, 'workers_per_process': config.WORKERS, 'embedded_worker': config.EMBEDDED_WORKER},
            'limits': {'max_archive_mb': config.MAX_ARCHIVE // 2**20, 'max_unpacked_mb': config.MAX_UNPACKED // 2**20, 'max_entries': config.MAX_ENTRIES,
                       'max_file_kb': config.MAX_FILE // 1024, 'scan_timeout_s': config.SCAN_TIMEOUT, 'tool_timeout_s': config.TOOL_TIMEOUT,
                       'worker_memory_mb': config.WORKER_MEMORY_MB, 'queue': config.MAX_QUEUE},
            'database': {'path_name': db.name, 'size_kb': db.stat().st_size // 1024 if db.exists() else 0, 'schema_version': store.schema_version()},
            'disk_free_gb': round(usage.free / 2**30, 1), 'local_roots_enabled': bool(config.LOCAL_ROOTS), 'system_proxy': config.USE_SYSTEM_PROXY,
            'webhook_enabled': bool(config.GITHUB_WEBHOOK_SECRET), 'resource_limits': hasattr(__import__('os'), 'setsid'),
            'frontend_build': (config.FRONTEND_DIST / 'index.html').exists(), 'scanners': [{'name': s['name'], 'available': s['available'], 'version': s['version']} for s in catalog()]}


@app.get('/api/dashboard')
def dashboard():
    audits = store.get()
    projects = store.list_projects()
    stats = store.open_finding_stats()
    completed = [a for a in audits if a['status'] == 'completed']
    trend = [{'id': a['id'], 'created': a['created'], 'source': a['source'], 'score': (a['summary'] or {}).get('score'), 'counts': (a['summary'] or {}).get('counts')}
             for a in reversed(completed[:30])]
    latest = store.get(completed[0]['id']) if completed else None
    categories, coverage = {}, None
    if latest:
        for f in latest['result']['findings']:
            categories[f['category']] = categories.get(f['category'], 0) + 1
        cov = latest['result']['coverage']
        coverage = {'scanned': cov.get('scanned', 0), 'discovered': cov.get('discovered', 0), 'score': latest['result']['score'],
                    'tools': latest['result'].get('tools', []), 'gaps': latest['result'].get('gaps', []), 'audit_id': latest['id']}
    risky = sorted([p for p in projects if p['last_audit'] and p['last_audit']['score'] is not None], key=lambda p: p['last_audit']['score'])[:5]
    recs = latest['result'].get('recommendations', [])[:5] if latest else []
    scores = [a['summary']['score'] for a in completed if a.get('summary') and a['summary'].get('score') is not None]
    return {'workspace': store.workspace.get(), 'projects': len(projects), 'audits': len(audits), 'running': sum(a['status'] in ('queued', 'running') for a in audits),
            'open_by_severity': stats['open_by_severity'], 'open_total': stats['open_total'], 'fixed_total': stats['fixed_total'],
            'status_facets': stats['facets'].get('status', {}), 'posture': round(sum(scores[:10]) / len(scores[:10])) if scores else None,
            'trend': trend, 'categories': categories, 'coverage': coverage, 'risky_projects': risky, 'recommendations': recs,
            'recent': store.recent_events(25), 'agents': _agent_status(latest), 'scanners': [{'name': s['name'], 'available': s['available'], 'integrated': s['integrated'], 'kind': s['kind']} for s in catalog()],
            'notifications': store.list_notifications(10)}


# ------------------------------------------------------------------ projetos

class ProjectIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    description: str = Field('', max_length=2000)
    source_type: str = Field('repo', pattern='^(repo|zip|local|file)$')
    source_url: str = Field('', max_length=300)
    default_ref: str = Field('', max_length=200)
    owner: str = Field('local', max_length=120)
    tags: list[str] = Field(default_factory=list, max_length=20)
    config: dict = Field(default_factory=dict)


class ProjectPatch(BaseModel):
    name: Optional[str] = Field(None, max_length=120)
    description: Optional[str] = Field(None, max_length=2000)
    source_url: Optional[str] = Field(None, max_length=300)
    default_ref: Optional[str] = Field(None, max_length=200)
    owner: Optional[str] = Field(None, max_length=120)
    tags: Optional[list[str]] = None
    config: Optional[dict] = None
    archived: Optional[int] = Field(None, ge=0, le=1)


def _validate_project_source(source_type, url, ref):
    if source_type == 'repo':
        try:
            archive_url(url, ref)
        except SourceError as exc:
            raise HTTPException(400, str(exc)) from exc
    elif url and source_type == 'local' and not config.LOCAL_ROOTS:
        raise HTTPException(400, 'Projetos locais desativados (defina CIS_LOCAL_ROOTS).')


@app.get('/api/projects')
def projects(archived: bool = False):
    return store.list_projects(archived)


@app.post('/api/projects', status_code=201)
def create_project(body: ProjectIn):
    _validate_project_source(body.source_type, body.source_url.strip(), body.default_ref.strip())
    return store.create_project(body.name.strip(), body.source_type, body.source_url.strip(), body.description, body.default_ref.strip(), body.owner, body.tags, body.config)


@app.get('/api/projects/{pid}')
def get_project(pid: str):
    p = store.get_project(_aid(pid))
    if not p:
        raise HTTPException(404, 'Projeto não encontrado.')
    p['audits'] = store.audits_for_project(pid)
    p['schedules'] = [s for s in store.list_schedules() if s['project_id'] == pid]
    return p


@app.patch('/api/projects/{pid}')
def patch_project(pid: str, body: ProjectPatch):
    p = store.get_project(_aid(pid))
    if not p:
        raise HTTPException(404, 'Projeto não encontrado.')
    values = body.model_dump(exclude_none=True)
    if 'source_url' in values or 'default_ref' in values:
        _validate_project_source(p['source_type'], values.get('source_url', p['source_url']), values.get('default_ref', p['default_ref']))
    return store.update_project(pid, values)


@app.delete('/api/projects/{pid}')
def delete_project(pid: str):
    ids = [a['id'] for a in store.audits_for_project(_aid(pid))]
    if not store.delete_project(pid):
        raise HTTPException(409, 'Projeto inexistente ou com auditoria em andamento.')
    for aid in ids:
        shutil.rmtree(snapshot_dir(store.workspace.get(), aid), ignore_errors=True)
    return {'deleted': True}


@app.post('/api/projects/{pid}/scan', status_code=202)
def scan_project(pid: str, profile: str = 'standard'):
    p = store.get_project(_aid(pid))
    if not p or p['source_type'] != 'repo':
        raise HTTPException(400, 'Somente projetos de repositório remoto podem ser reauditados diretamente; envie um novo ZIP para os demais.')
    if profile not in PROFILES:
        raise HTTPException(400, 'Perfil inválido.')
    try:
        return {'id': _enqueue_project(p, profile, 'manual'), 'status': 'queued'}
    except QueueFull as exc:
        raise HTTPException(429, str(exc)) from exc


# ------------------------------------------------------------------ auditorias

class AuditIn(BaseModel):
    source_type: str = Field('repo', pattern='^(repo|local)$')
    url: str = Field('', max_length=300)
    ref: str = Field('', max_length=200)
    local_path: str = Field('', max_length=500)
    project_id: Optional[str] = None
    profile: str = 'standard'
    agents: Optional[list[str]] = None
    scanners: Optional[list[str]] = None
    allow_network: bool = False
    authorized: bool = False
    create_project: bool = True
    project_name: str = Field('', max_length=120)


class GitHubInput(BaseModel):
    url: str = Field(max_length=250)
    authorized: bool = False


@app.post('/api/audits', status_code=202)
def create_audit(body: AuditIn):
    if not body.authorized:
        raise HTTPException(400, 'Confirme a autorização para inspecionar.')
    options = _options(body.profile, body.agents, body.scanners, body.allow_network)
    project_id = body.project_id
    if project_id and not store.get_project(_aid(project_id)):
        raise HTTPException(404, 'Projeto não encontrado.')
    if body.source_type == 'repo':
        try:
            archive_url(body.url, body.ref)
            ref = validate_ref(body.ref)
        except SourceError as exc:
            raise HTTPException(400, str(exc)) from exc
        source = body.url.strip()
        spec = {'kind': 'repo', 'url': source, 'ref': ref}
    else:
        if not config.LOCAL_ROOTS:
            raise HTTPException(400, 'Projetos locais estão desativados. Defina CIS_LOCAL_ROOTS com as pastas autorizadas.')
        source, ref = body.local_path.strip(), ''
        spec = {'kind': 'local', 'local_path': source}
    if not project_id and body.create_project:
        existing = next((p for p in store.list_projects(True) if p['source_url'] == source), None)
        project_id = existing['id'] if existing else store.create_project(body.project_name.strip() or source.rstrip('/').split('/')[-1] or 'Projeto', body.source_type, source, '', ref)['id']
    aid = uuid4().hex
    store.create(aid, source, body.source_type, project_id, ref, body.profile, options)
    _submit({**spec, 'audit_id': aid, 'ws': store.workspace.get(), 'source': source, 'options': options})
    return {'id': aid, 'status': 'queued', 'project_id': project_id}


@app.post('/api/audits/github', status_code=202)
def github(body: GitHubInput):
    """Compatibilidade 0.1."""
    return create_audit(AuditIn(source_type='repo', url=body.url, authorized=body.authorized))


@app.post('/api/audits/zip', status_code=202)
async def upload(request: Request, profile: str = 'standard', project_id: Optional[str] = None, filename: Optional[str] = None,
                 allow_network: bool = False, name: str = Query('', max_length=120), agents: Optional[str] = Query(None, max_length=1000),
                 scanners: Optional[str] = Query(None, max_length=500)):
    if request.headers.get('X-CIS-Authorized') != '1':
        raise HTTPException(400, 'Confirme a autorização para inspecionar.')
    single = bool(filename)
    ctype = request.headers.get('content-type', '').split(';')[0]
    if not single and ctype not in {'application/zip', 'application/octet-stream', 'application/x-zip-compressed'}:
        raise HTTPException(415, 'Envie um arquivo ZIP.')
    options = _options(profile, [a for a in agents.split(',') if a] if agents else None,
                       [x for x in scanners.split(',') if x] if scanners is not None else None, allow_network)
    if project_id and not store.get_project(_aid(project_id)):
        raise HTTPException(404, 'Projeto não encontrado.')
    limit = config.MAX_FILE if single else config.MAX_ARCHIVE
    aid = uuid4().hex
    inbox = store.data_dir() / 'inbox'
    path = inbox / f'{aid}.bin'
    try:
        inbox.mkdir(parents=True, exist_ok=True)
        size = 0
        with path.open('xb') as out:
            async for chunk in request.stream():
                size += len(chunk)
                if size > limit:
                    raise HTTPException(413, f'Arquivo acima de {limit // 1024} KiB.' if single else f'ZIP acima de {limit // 2**20} MiB.')
                out.write(chunk)
        if not size:
            raise HTTPException(400, 'Arquivo vazio.')
        source = (filename if single else (name or 'ZIP local'))[:200]
        if not project_id and name:
            existing = next((p for p in store.list_projects(True) if p['name'] == name and p['source_type'] in ('zip', 'file')), None)
            project_id = existing['id'] if existing else store.create_project(name, 'file' if single else 'zip')['id']
        store.create(aid, source, 'file' if single else 'zip', project_id, None, profile, options)
        spec = {'audit_id': aid, 'ws': store.workspace.get(), 'kind': 'file' if single else 'zip', 'upload': str(path), 'source': source, 'options': options}
        if single:
            spec['filename'] = filename
        _submit(spec)
    except BaseException:
        path.unlink(missing_ok=True)
        raise
    return {'id': aid, 'status': 'queued', 'project_id': project_id}


@app.get('/api/audits')
def history(project_id: Optional[str] = None):
    return store.audits_for_project(_aid(project_id)) if project_id else store.get()


@app.get('/api/audits/compare')
def compare_audits(base: str, head: str):
    b, h = _audit(base, True), _audit(head, True)
    return reports.compare(b, h)


@app.get('/api/audits/{audit_id}')
def detail(audit_id: str):
    return _audit(audit_id)


@app.delete('/api/audits/{audit_id}')
def delete(audit_id: str):
    if not store.delete(_aid(audit_id)):
        raise HTTPException(409, 'Auditoria ausente ou em processamento.')
    shutil.rmtree(snapshot_dir(store.workspace.get(), audit_id), ignore_errors=True)
    return {'deleted': True}


@app.post('/api/audits/{audit_id}/cancel')
def cancel(audit_id: str):
    if not store.request_cancel(_aid(audit_id)):
        raise HTTPException(409, 'Auditoria não está em andamento.')
    store.add_event(audit_id, 'info', 'Cancelamento solicitado pelo usuário.', agent='Orchestrator')
    return {'cancel_requested': True}


@app.get('/api/audits/{audit_id}/events')
def audit_events(audit_id: str, after: int = 0):
    row = _audit(audit_id)
    return {'status': row['status'], 'stage': row['stage'], 'progress': row['progress'], 'events': store.events(audit_id, after)}


@app.get('/api/audits/{audit_id}/stream')
async def stream(audit_id: str, request: Request, after: int = 0):
    """Server-Sent Events com os eventos reais persistidos pelo worker."""
    _aid(audit_id)
    ws = store.workspace.get()
    if not await run_in_threadpool(store.get, audit_id, ws):
        raise HTTPException(404, 'Auditoria não encontrada.')

    async def gen():
        last = after
        idle = 0
        while not await request.is_disconnected():
            evs = await run_in_threadpool(store.events, audit_id, last, 200, ws)
            st = await run_in_threadpool(store.status_of, audit_id, ws)
            for e in evs:
                last = e['id']
                yield f'id: {e["id"]}\nevent: audit\ndata: {json.dumps(e, ensure_ascii=False)}\n\n'
            row = await run_in_threadpool(store.get, audit_id, ws)
            yield f'event: status\ndata: {json.dumps({"status": row["status"], "stage": row["stage"], "progress": row["progress"]})}\n\n'
            if st and st['status'] in ('completed', 'failed', 'cancelled') and not evs:
                idle += 1
                if idle > 1:
                    yield 'event: end\ndata: {}\n\n'
                    return
            await asyncio.sleep(0.6)

    return StreamingResponse(gen(), media_type='text/event-stream', headers={'Cache-Control': 'no-store', 'X-Accel-Buffering': 'no'})


@app.get('/api/audits/{audit_id}/export')
def export(audit_id: str):
    row = _audit(audit_id, True)
    return JSONResponse(row, headers={'Content-Disposition': f'attachment; filename="cis-{audit_id}.json"'})


@app.get('/api/audits/{audit_id}/report')
def report(audit_id: str, kind: str = 'technical', format: str = 'md', base: Optional[str] = None):
    row = _audit(audit_id, True)
    if kind not in reports.KINDS or format not in reports.FORMATS:
        raise HTTPException(400, 'Tipo ou formato de relatório inválido.')
    comparison = None
    if kind == 'comparison':
        if not base:
            raise HTTPException(400, 'Informe a auditoria base para comparação.')
        comparison = reports.compare(_audit(base, True), row)
    content, media, filename = reports.export(row, kind, format, store.get_settings(), comparison)
    return Response(content, media_type=media, headers={'Content-Disposition': f'attachment; filename="{filename}"'})


@app.get('/api/audits/{audit_id}/gate')
def gate(audit_id: str):
    row = _audit(audit_id, True)
    return evaluate(row['result']['findings'], store.get_settings()['gate'])


# ------------------------------------------------------------------ achados

class StatusIn(BaseModel):
    status: str
    note: str = Field('', max_length=2000)


@app.get('/api/findings')
def findings(q: str = Query('', max_length=100), severity: Optional[str] = None, status: Optional[str] = None, confidence: Optional[str] = None,
             category: Optional[str] = None, scanner: Optional[str] = None, cwe: Optional[str] = None, audit_id: Optional[str] = None,
             project_id: Optional[str] = None, sort: str = 'severity', page: int = 1, page_size: int = 50):
    if audit_id:
        _aid(audit_id)
    return store.search_findings(q, severity, status, confidence, category, scanner, cwe, audit_id, project_id, True, sort, page, page_size)


@app.get('/api/audits/{audit_id}/findings/{fid}')
def finding(audit_id: str, fid: str):
    if not FID.fullmatch(fid):
        raise HTTPException(404, 'Achado não encontrado.')
    f = store.get_finding(_aid(audit_id), fid)
    if not f:
        raise HTTPException(404, 'Achado não encontrado.')
    audit = store.get(audit_id)
    f['audit'] = {k: audit.get(k) for k in ('id', 'source', 'ref', 'commit_sha', 'created', 'project_id')}
    f['patch_supported'] = supports(f['rule'])
    f['remediations'] = [r for r in store.list_remediations(audit_id) if r['finding_id'] == fid]
    f['state_labels'] = STATE_LABELS
    return f


@app.post('/api/audits/{audit_id}/findings/{fid}/status')
def finding_status(audit_id: str, fid: str, body: StatusIn):
    if not FID.fullmatch(fid) or body.status not in VALIDATION_STATES:
        raise HTTPException(400, 'Estado inválido.')
    try:
        f = store.set_finding_status(_aid(audit_id), fid, body.status, body.note)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    if not f:
        raise HTTPException(404, 'Achado não encontrado.')
    return f


# ------------------------------------------------------------------ explorador de código

def _snap(audit_id):
    root = snapshot_dir(store.workspace.get(), _aid(audit_id))
    if not root.is_dir():
        raise HTTPException(404, 'Snapshot de código não retido para esta auditoria (verifique a configuração de privacidade).')
    return root


def _safe_file(root: Path, rel: str):
    parts = PurePosixPath(rel or '').parts
    if not parts or '..' in parts or rel.startswith('/') or '\\' in rel or ':' in rel:
        raise HTTPException(400, 'Caminho inválido.')
    target = (root / Path(*parts)).resolve()
    if root.resolve() not in target.parents or not target.is_file() or target.is_symlink():
        raise HTTPException(404, 'Arquivo não encontrado no snapshot.')
    return target


@app.get('/api/audits/{audit_id}/files')
def files(audit_id: str):
    root = _snap(audit_id)
    row = _audit(audit_id)
    counts = {}
    for f in (row.get('result') or {}).get('findings', []):
        counts.setdefault(f['file'], {'total': 0, 'max': 'INFO'})
        counts[f['file']]['total'] += 1
        order = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']
        if order.index(f['severity']) < order.index(counts[f['file']]['max']):
            counts[f['file']]['max'] = f['severity']
    out = []
    for p in sorted(root.rglob('*')):
        if p.is_file() and not p.is_symlink():
            rel = p.relative_to(root).as_posix()
            out.append({'path': rel, 'size': p.stat().st_size, 'findings': counts.get(rel, {}).get('total', 0), 'max_severity': counts.get(rel, {}).get('max')})
    return {'files': out, 'skipped': (row.get('result') or {}).get('skipped_files', [])}


def _masked_text(path, text, findings):
    lines = text.splitlines()
    sensitive = set(secret_lines(path, text)) | {f['line'] for f in findings if f['file'] == path and f.get('category') == 'Credenciais'}
    return '\n'.join(mask_lines(lines, sensitive)), sorted(sensitive)


@app.get('/api/audits/{audit_id}/file')
def file_content(audit_id: str, path: str = Query(..., max_length=500)):
    root = _snap(audit_id)
    target = _safe_file(root, path)
    row = _audit(audit_id)
    fnds = [f for f in (row.get('result') or {}).get('findings', []) if f['file'] == path]
    text = target.read_text(encoding='utf-8', errors='replace')
    masked, sensitive = _masked_text(path, text, fnds)
    return {'path': path, 'content': masked, 'masked_lines': sensitive, 'symbols': symbols(path, text),
            'findings': [{k: f.get(k) for k in ('id', 'rule', 'title', 'severity', 'confidence', 'line', 'end_line', 'status')} for f in fnds],
            'read_only': True}


@app.get('/api/audits/{audit_id}/search')
def code_search(audit_id: str, q: str = Query(..., min_length=2, max_length=100), case: bool = False):
    root = _snap(audit_id)
    results = []
    needle = q if case else q.lower()
    for p in sorted(root.rglob('*')):
        if not p.is_file() or p.is_symlink():
            continue
        rel = p.relative_to(root).as_posix()
        text = p.read_text(encoding='utf-8', errors='replace')
        sens = set(secret_lines(rel, text))
        for i, line in enumerate(text.splitlines(), 1):
            if needle in (line if case else line.lower()):
                results.append({'file': rel, 'line': i, 'text': mask_lines([line], [1] if i in sens else [])[0][:300]})
                if len(results) >= 300:
                    return {'results': results, 'truncated': True}
    return {'results': results, 'truncated': False}


@app.get('/api/audits/{audit_id}/diff')
def file_diff(audit_id: str, base: str, path: str = Query(..., max_length=500)):
    import difflib
    head_root, base_root = _snap(audit_id), _snap(base)
    def read(root):
        try:
            t = _safe_file(root, path).read_text(encoding='utf-8', errors='replace')
            return _masked_text(path, t, [])[0].splitlines()
        except HTTPException:
            return []
    diff = list(difflib.unified_diff(read(base_root), read(head_root), f'base/{path}', f'atual/{path}', lineterm='', n=3))
    return {'path': path, 'diff': '\n'.join(diff[:5000]), 'changed': bool(diff)}


@app.get('/api/audits/{audit_id}/attack-surface')
def attack_surface(audit_id: str):
    row = _audit(audit_id, True)
    arch = row['result']['architecture']
    cat_map = {'Banco de dados': 'database', 'Dependências': None, 'Infraestrutura': 'container', 'IA': 'ai', 'Autenticação': 'auth', 'API': 'backend', 'Autorização': 'backend'}
    comps = []
    for c in arch['components']:
        files_set = set(c.get('files') or [])
        related = [f for f in row['result']['findings'] if f['file'] in files_set or (cat_map.get(f.get('category')) == c['type'] and c['type'] != 'backend')]
        if c['type'] == 'backend':
            related += [f for f in row['result']['findings'] if f.get('category') in {'API', 'Autorização', 'Código', 'Configuração'} and f not in related]
        comps.append({**c, 'findings': [{k: f[k] for k in ('id', 'title', 'severity', 'file', 'line')} for f in related[:50]],
                      'finding_count': len(related), 'mapping': 'arquivo de evidência ou categoria do achado'})
    return {'components': comps, 'edges': arch['edges'], 'entry_points': arch['entry_points'], 'trust_boundaries': arch['trust_boundaries']}


# ------------------------------------------------------------------ agentes, scanners, perfis, regras

def _agent_status(latest):
    by_name = {a['name']: a for a in ((latest or {}).get('result') or {}).get('agents', [])}
    settings = store.get_settings()
    out = []
    for a in AGENTS:
        last = by_name.get(a['name'])
        cfg = settings['ai'].get('agents', {}).get(a['name'], {})
        out.append({**a, 'last_status': last['status'] if last else 'idle', 'last_findings': last['findings'] if last else 0,
                    'last_duration': last.get('duration', 0) if last else 0, 'ai_provider': cfg.get('provider') or settings['ai'].get('provider') or 'none',
                    'ai_model': cfg.get('model') or settings['ai'].get('model') or '', 'limits': {'max_findings': config.MAX_FINDINGS, 'tool_timeout': settings['limits']['tool_timeout']}})
    return out


@app.get('/api/agents')
def agents():
    audits = store.get()
    running = next((a for a in audits if a['status'] in ('running', 'queued')), None)
    completed = next((a for a in audits if a['status'] == 'completed'), None)
    latest = store.get(completed['id']) if completed else None
    live = {}
    if running:
        for e in store.events(running['id'], 0, 2000):
            if e['kind'] == 'agent' and e['agent']:
                live[e['agent']] = (e.get('data') or {}).get('status')
    usage = store.ai_usage_summary()
    return {'agents': _agent_status(latest), 'running_audit': running, 'live': live, 'last_audit': completed, 'stages': [{'id': s[0], 'label': s[1], 'agent': s[2]} for s in STAGES],
            'ai_usage': usage}


@app.get('/api/agents/{name}/activity')
def agent_activity(name: str):
    if name not in {a['name'] for a in AGENTS}:
        raise HTTPException(404, 'Agente desconhecido.')
    return store.agent_activity(name)


class AgentConfigIn(BaseModel):
    provider: str = Field('', max_length=20)
    model: str = Field('', max_length=80)


@app.put('/api/agents/{name}/config')
def agent_config(name: str, body: AgentConfigIn):
    if name not in {a['name'] for a in AGENTS} or (body.provider and body.provider not in ai.PROVIDERS and body.provider != 'none'):
        raise HTTPException(400, 'Agente ou provedor inválido.')
    current = store.get_settings()['ai']
    current['agents'] = {**current.get('agents', {}), name: {'provider': body.provider, 'model': body.model}}
    return store.set_settings('ai', {'agents': current['agents']})


@app.get('/api/scanners')
def scanners():
    return catalog()


@app.get('/api/profiles')
def profiles():
    avail = {n: a.detect()['available'] for n, a in ADAPTERS.items()}
    return [{'id': k, **v, 'scanner_availability': {s: avail.get(s, False) for s in v['scanners']},
             'limitations': ['Sem execução do código analisado (sem DAST).'] + (['Consulta de vulnerabilidades requer rede autorizada.'] if v['osv'] else [])} for k, v in PROFILES.items()]


@app.get('/api/rules')
def rules():
    return rule_catalog()


# ------------------------------------------------------------------ copilot e IA

class CopilotIn(BaseModel):
    audit_id: str
    question: str = Field(min_length=2, max_length=1000)
    use_ai: bool = False
    include_code: bool = False


@app.post('/api/copilot')
def copilot(body: CopilotIn):
    row = _audit(body.audit_id, True)
    try:
        return ai.copilot(body.question, row, body.use_ai, body.include_code)
    except ai.AIError as exc:
        raise HTTPException(400, str(exc)) from exc


@app.get('/api/audits/{audit_id}/threat')
def threat(audit_id: str):
    """Modelo de ameaças e caminhos de ataque (determinístico, fundamentado em evidência)."""
    row = _audit(audit_id, True)
    tm = row['result'].get('threat_model') or {}
    return {**tm, 'data_flows': row['result'].get('data_flows', []),
            'entry_points': row['result'].get('architecture', {}).get('entry_points', [])}


class AnalysisIn(BaseModel):
    audit_id: str
    kind: str = Field(pattern='^(narrative|triage)$')
    include_code: bool = False
    finding_ids: Optional[list[str]] = None


@app.post('/api/ai/analysis')
def ai_analysis(body: AnalysisIn):
    """Análise assistida por IA: narrativa de caminhos de ataque ou triagem de falsos positivos.

    Opt-in: usa o provedor configurado, recebe metadados (código mascarado só com permissão),
    registra o uso de tokens e nunca altera o estado dos achados automaticamente.
    """
    row = _audit(body.audit_id, True)
    settings = store.get_settings()
    if settings['ai'].get('provider') not in ai.PROVIDERS:
        raise HTTPException(400, 'Nenhum provedor de IA configurado (Settings › IA).')
    try:
        if body.kind == 'narrative':
            return {'kind': 'narrative', **ai.attack_narrative(row, settings, body.include_code)}
        return {'kind': 'triage', **ai.assess_findings(row, settings, body.finding_ids, body.include_code)}
    except ai.AIError as exc:
        raise HTTPException(400, str(exc)) from exc


@app.get('/api/ai/providers')
def providers():
    return {'providers': ai.provider_status(), 'usage': store.ai_usage_summary(), 'settings': store.get_settings()['ai']}


@app.get('/api/ai/models/{provider}')
def ai_models(provider: str):
    """Lista modelos de geração de texto do provedor (ao vivo com a chave; senão, catálogo curado)."""
    try:
        return ai.list_models(provider, store.get_settings())
    except ai.AIError as exc:
        raise HTTPException(400, str(exc)) from exc


class KeyIn(BaseModel):
    key: str = Field(min_length=8, max_length=300)


@app.put('/api/ai/keys/{provider}')
def put_key(provider: str, body: KeyIn, request: Request):
    require_admin(request)
    try:
        where = ai.set_key(provider, body.key.strip())
    except ai.AIError as exc:
        raise HTTPException(400, str(exc)) from exc
    return {'stored': True, 'location': where}


@app.delete('/api/ai/keys/{provider}')
def delete_key(provider: str, request: Request):
    require_admin(request)
    ai.delete_key(provider)
    return {'deleted': True}


@app.post('/api/ai/test')
def test_ai():
    settings = store.get_settings()
    try:
        text, usage = ai.chat(settings['ai'].get('provider'), settings['ai'].get('model'), 'Responda apenas: OK', 'Teste de conectividade do CIS.', 10, settings, 'connectivity-test')
    except ai.AIError as exc:
        raise HTTPException(400, str(exc)) from exc
    return {'ok': True, 'reply': text[:100], 'usage': usage}


# ------------------------------------------------------------------ correções

class DecisionIn(BaseModel):
    status: str = Field(pattern='^(APPROVED|REJECTED)$')
    note: str = Field('', max_length=2000)


@app.post('/api/audits/{audit_id}/findings/{fid}/remediation', status_code=201)
def create_remediation(audit_id: str, fid: str):
    if not FID.fullmatch(fid):
        raise HTTPException(404, 'Achado não encontrado.')
    f = store.get_finding(_aid(audit_id), fid)
    if not f:
        raise HTTPException(404, 'Achado não encontrado.')
    if not supports(f['rule']):
        raise HTTPException(422, 'Não há transformação automática segura para esta regra; siga a recomendação manual.')
    target = _safe_file(_snap(audit_id), f['file'])
    text = target.read_text(encoding='utf-8', errors='replace')
    proposal = propose(f, text)
    if not proposal:
        raise HTTPException(422, 'O padrão da linha não corresponde a uma transformação suportada.')
    check = reinspect(f, proposal['new_text'], text)
    rem = store.save_remediation(audit_id, fid, f['file'], proposal['patch'], proposal['rationale'], proposal['impact'], proposal['tests'], check)
    store.add_event(audit_id, 'remediation', f'Proposta de correção gerada para {f["rule"]} em {f["file"]}:{f["line"]}.', agent='Remediation Advisor')
    return rem


@app.get('/api/remediations')
def remediations(audit_id: Optional[str] = None):
    return store.list_remediations(_aid(audit_id) if audit_id else None)


@app.post('/api/remediations/{rid}/decision')
def decide(rid: str, body: DecisionIn):
    rem = store.decide_remediation(_aid(rid), body.status, body.note)
    if not rem:
        raise HTTPException(409, 'Proposta inexistente ou já decidida.')
    if body.status == 'APPROVED':
        try:
            store.set_finding_status(rem['audit_id'], rem['finding_id'], 'IN_REMEDIATION', f'Patch {rid[:8]} aprovado para aplicação manual. {body.note}'.strip())
        except ValueError:
            pass
    return rem


@app.get('/api/remediations/{rid}/patch')
def download_patch(rid: str):
    rem = store.get_remediation(_aid(rid))
    if not rem or rem['status'] != 'APPROVED':
        raise HTTPException(409, 'Somente patches aprovados podem ser exportados.')
    return PlainTextResponse(rem['patch'], headers={'Content-Disposition': f'attachment; filename="cis-fix-{rid[:8]}.patch"'})


# ------------------------------------------------------------------ automação

class ScheduleIn(BaseModel):
    project_id: str
    interval_hours: int = Field(ge=1, le=24 * 30)
    profile: str = 'standard'


class GateIn(BaseModel):
    audit_id: str


@app.get('/api/schedules')
def schedules():
    return store.list_schedules()


@app.post('/api/schedules', status_code=201)
def create_schedule(body: ScheduleIn):
    p = store.get_project(_aid(body.project_id))
    if not p or p['source_type'] != 'repo':
        raise HTTPException(400, 'Agendamentos exigem projeto de repositório remoto.')
    if body.profile not in PROFILES:
        raise HTTPException(400, 'Perfil inválido.')
    return {'id': store.create_schedule(p['id'], body.interval_hours, body.profile)}


@app.patch('/api/schedules/{sid}')
def patch_schedule(sid: str, enabled: bool):
    store.update_schedule(_aid(sid), enabled)
    return {'enabled': enabled}


@app.delete('/api/schedules/{sid}')
def delete_schedule(sid: str):
    if not store.delete_schedule(_aid(sid)):
        raise HTTPException(404, 'Agendamento não encontrado.')
    return {'deleted': True}


@app.post('/api/gate/evaluate')
def gate_evaluate(body: GateIn):
    row = _audit(body.audit_id, True)
    return evaluate(row['result']['findings'], store.get_settings()['gate'])


@app.post('/api/webhooks/github', status_code=202)
async def github_webhook(request: Request):
    """Webhook do GitHub (push/pull_request) com assinatura HMAC SHA-256 obrigatória."""
    if not config.GITHUB_WEBHOOK_SECRET:
        raise HTTPException(404, 'Webhook desativado.')
    body = await request.body()
    if len(body) > 1024 * 1024:
        raise HTTPException(413, 'Payload acima do limite.')
    expected = 'sha256=' + hmac.new(config.GITHUB_WEBHOOK_SECRET.encode(), body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, request.headers.get('X-Hub-Signature-256', '')):
        raise HTTPException(401, 'Assinatura inválida.')
    event = request.headers.get('X-GitHub-Event', '')
    try:
        payload = json.loads(body)
    except ValueError as exc:
        raise HTTPException(400, 'JSON inválido.') from exc
    repo_url = str((payload.get('repository') or {}).get('html_url', ''))
    if event == 'push':
        sha, trigger = payload.get('after'), 'push'
    elif event == 'pull_request' and payload.get('action') in {'opened', 'synchronize', 'reopened'}:
        sha, trigger = ((payload.get('pull_request') or {}).get('head') or {}).get('sha'), 'pull_request'
    else:
        return {'ignored': True, 'reason': 'Evento não tratado.'}
    if not sha or not re.fullmatch(r'[0-9a-f]{40}', str(sha)):
        return {'ignored': True, 'reason': 'Commit ausente.'}
    token = store.workspace.set('real')
    try:
        projects = [p for p in store.list_projects() if p['source_url'].rstrip('/') == repo_url.rstrip('/') and (p.get('config') or {}).get('automation', {}).get(f'on_{trigger}')]
        queued = []
        for p in projects:
            try:
                queued.append(_enqueue_project(p, (p['config'].get('automation') or {}).get('profile', 'quick'), trigger, sha))
            except QueueFull:
                store.notify('warning', 'Webhook não processado', f'Fila ocupada para {p["name"]} ({sha[:8]}).')
    finally:
        store.workspace.reset(token)
    return {'queued': queued}


@app.get('/api/notifications')
def notifications():
    return store.list_notifications()


@app.post('/api/notifications/read')
def notifications_read():
    store.mark_notifications_read()
    return {'ok': True}


# ------------------------------------------------------------------ configurações e dados

@app.get('/api/settings')
def get_settings():
    return {'settings': store.get_settings(), 'providers': ai.provider_status(), 'scanners': catalog(), 'state_labels': STATE_LABELS}


@app.put('/api/settings/{section}')
def put_settings(section: str, values: dict):
    if section == 'ai' and values.get('provider') not in (None, 'none', *ai.PROVIDERS):
        raise HTTPException(400, 'Provedor inválido.')
    if section == 'ai' and values.get('ollama_url'):
        try:
            ai._check_ollama_url(values['ollama_url'])
        except ai.AIError as exc:
            raise HTTPException(400, str(exc)) from exc
    if section == 'scanners' and any(s not in ADAPTERS for s in values.get('disabled', [])):
        raise HTTPException(400, 'Scanner desconhecido.')
    if section == 'limits':
        for k, v in values.items():
            if not isinstance(v, int) or v < 1 or v > 10_000_000:
                raise HTTPException(400, f'Limite inválido: {k}.')
    try:
        return store.set_settings(section, values)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc


@app.get('/api/data/export')
def export_all():
    data = {'workspace': store.workspace.get(), 'projects': store.list_projects(True), 'audits': [store.get(a['id']) for a in store.get()],
            'remediations': store.list_remediations(), 'settings': store.get_settings()}
    return JSONResponse(data, headers={'Content-Disposition': 'attachment; filename="cis-export.json"'})


class PurgeIn(BaseModel):
    confirm: str


@app.post('/api/data/purge')
def purge(body: PurgeIn):
    """Exclui todas as auditorias finalizadas do workspace ativo (ação destrutiva com confirmação textual)."""
    if body.confirm != 'EXCLUIR':
        raise HTTPException(400, 'Digite EXCLUIR para confirmar.')
    removed = 0
    for a in store.get():
        if store.delete(a['id']):
            removed += 1
            shutil.rmtree(snapshot_dir(store.workspace.get(), a['id']), ignore_errors=True)
    return {'deleted': removed}


# ------------------------------------------------------------------ demonstração

@app.post('/api/demo/seed', status_code=202)
def demo_seed():
    if any(a['status'] in ('queued', 'running') for a in store.get(ws='demo')):
        raise HTTPException(409, 'Demonstração em processamento.')
    token = store.workspace.set('demo')
    try:
        ids = demo.seed(_submit)
    finally:
        store.workspace.reset(token)
    return {'audits': ids, 'workspace': 'demo'}


# ------------------------------------------------------------------ frontend

def _spa_index():
    dist = config.FRONTEND_DIST / 'index.html'
    if dist.exists():
        return FileResponse(dist, headers={'Content-Security-Policy': CSP})
    return FileResponse(config.LEGACY_FRONTEND / 'index.html', headers={'Content-Security-Policy': CSP.replace(" 'unsafe-inline'", '')})


if (config.FRONTEND_DIST / 'assets').is_dir():
    app.mount('/assets', StaticFiles(directory=config.FRONTEND_DIST / 'assets'), name='assets')
elif config.LEGACY_FRONTEND.is_dir():
    app.mount('/assets', StaticFiles(directory=config.LEGACY_FRONTEND), name='assets')
if config.LEGACY_FRONTEND.is_dir():
    app.mount('/legacy-assets', StaticFiles(directory=config.LEGACY_FRONTEND), name='legacy-assets')


@app.get('/legacy')
def legacy():
    html = (config.LEGACY_FRONTEND / 'index.html').read_text(encoding='utf-8').replace('/assets/', '/legacy-assets/')
    return Response(html, media_type='text/html', headers={'Content-Security-Policy': CSP.replace(" 'unsafe-inline'", '')})


@app.get('/{path:path}', include_in_schema=False)
def spa(path: str):
    if path.startswith('api/'):
        raise HTTPException(404, 'Rota não encontrada.')
    static = config.FRONTEND_DIST / path
    if path and static.is_file() and config.FRONTEND_DIST.resolve() in static.resolve().parents:
        return FileResponse(static)
    return _spa_index()
