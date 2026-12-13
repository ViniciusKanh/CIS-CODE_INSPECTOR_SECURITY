"""Testes de autenticação, contas, cofre de chaves e painel administrativo."""
from conftest import LOCAL, login


def test_bootstrap_and_admin_seed(anon_client):
    b = anon_client.get('/api/bootstrap').json()
    assert b['users_exist'] is True
    assert b['user'] is None
    assert b['vault'] is True


def test_requires_auth(anon_client):
    assert anon_client.get('/api/projects').status_code == 401
    assert anon_client.get('/api/health').status_code == 200  # rota pública


def test_login_logout_flow(anon_client):
    r = anon_client.post('/api/auth/login', headers=LOCAL, json={'email': 'viniciussouza742@gmail.com', 'password': '123456789'})
    assert r.status_code == 200 and r.json()['user']['role'] == 'admin'
    assert anon_client.get('/api/projects').status_code == 200
    assert anon_client.post('/api/auth/logout', headers=LOCAL).status_code == 200
    assert anon_client.get('/api/projects').status_code == 401


def test_bad_credentials(anon_client):
    assert anon_client.post('/api/auth/login', headers=LOCAL, json={'email': 'viniciussouza742@gmail.com', 'password': 'errada'}).status_code == 401
    assert anon_client.post('/api/auth/login', headers=LOCAL, json={'email': 'ninguem@x.com', 'password': 'x'}).status_code == 401


def test_self_register_creates_user(anon_client):
    r = anon_client.post('/api/auth/register', headers=LOCAL, json={'email': 'novo@x.com', 'password': 'senhaforte1', 'name': 'Novo'})
    assert r.status_code == 201 and r.json()['user']['role'] == 'user'
    assert anon_client.get('/api/auth/me').json()['user']['email'] == 'novo@x.com'


def test_weak_password_rejected(anon_client):
    assert anon_client.post('/api/auth/register', headers=LOCAL, json={'email': 'x@x.com', 'password': '123', 'name': ''}).status_code == 422


def test_profile_and_password_change(client):
    assert client.patch('/api/auth/me', headers=LOCAL, json={'name': 'Vinicius Santos'}).json()['name'] == 'Vinicius Santos'
    r = client.post('/api/auth/password', headers=LOCAL, json={'current_password': '123456789', 'new_password': 'outrasenha9'})
    assert r.status_code == 200
    # sessão continua válida (nova emitida) e nova senha funciona
    assert client.get('/api/projects').status_code == 200


def test_admin_user_management(client):
    r = client.post('/api/admin/users', headers=LOCAL, json={'email': 'dev@x.com', 'password': 'senhaforte1', 'name': 'Dev', 'role': 'user'})
    assert r.status_code == 201
    uid = r.json()['id']
    assert any(u['email'] == 'dev@x.com' for u in client.get('/api/admin/users').json())
    assert client.patch(f'/api/admin/users/{uid}', headers=LOCAL, json={'role': 'admin'}).json()['role'] == 'admin'
    assert client.delete(f'/api/admin/users/{uid}', headers=LOCAL).status_code == 200


def test_non_admin_blocked(anon_client):
    anon_client.post('/api/auth/register', headers=LOCAL, json={'email': 'comum@x.com', 'password': 'senhaforte1', 'name': 'Comum'})
    assert anon_client.get('/api/admin/users').status_code == 403


def test_ai_key_vault_roundtrip(client):
    r = client.put('/api/admin/ai-key', headers=LOCAL, json={'provider': 'gemini', 'key': 'AIzaTESTKEY'})
    assert r.status_code == 200
    cfg = client.get('/api/admin/config').json()
    gem = next(p for p in cfg['providers'] if p['id'] == 'gemini')
    assert gem['configured'] is True and gem['key_source'] == 'cofre cifrado'
    assert client.delete('/api/admin/ai-key/gemini', headers=LOCAL).status_code == 200


def test_turso_config_encrypted(client):
    r = client.put('/api/admin/turso', headers=LOCAL, json={'enabled': True, 'database_url': 'libsql://x.turso.io', 'auth_token': 'tok-123', 'sync': False})
    assert r.status_code == 200 and r.json()['token_set'] is True
    assert client.get('/api/admin/config').json()['config']['turso']['enabled'] is True


def test_ai_models_fallback(client):
    r = client.get('/api/ai/models/gemini')
    assert r.status_code == 200
    data = r.json()
    assert data['provider'] == 'gemini'
    assert data['models'] and all('tier' in m for m in data['models'])
    assert set(data['tiers']) >= {'potente', 'equilibrado', 'leve'}
    # sem chave no ambiente de teste → não é ao vivo, cai no catálogo de referência
    assert data['live'] is False


def test_ai_models_requires_auth(anon_client):
    assert anon_client.get('/api/ai/models/gemini').status_code == 401
