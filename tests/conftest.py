"""Fixtures compartilhadas: diretório de dados isolado por teste e worker inline."""
import pytest
from fastapi.testclient import TestClient

from cis import config, store


@pytest.fixture
def data_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(config, 'DATA', tmp_path)
    monkeypatch.setattr(store, 'DATA', None)
    monkeypatch.setattr(config, 'WORKER_MODE', 'inline')
    return tmp_path


@pytest.fixture
def anon_client(data_dir):
    """Cliente sem sessão (para testar o fluxo de autenticação)."""
    from cis.api import app
    with TestClient(app) as c:
        yield c


@pytest.fixture
def client(data_dir):
    """Cliente autenticado como administrador (preserva os testes existentes)."""
    from cis.api import app
    with TestClient(app) as c:
        r = c.post('/api/auth/login', headers={'X-CIS-Local': '1'},
                   json={'email': 'viniciussouza742@gmail.com', 'password': '123456789'})
        assert r.status_code == 200, r.text
        yield c


LOCAL = {'X-CIS-Local': '1'}


def login(client, email='viniciussouza742@gmail.com', password='123456789'):
    """Autentica um TestClient criado manualmente (persiste o cookie de sessão)."""
    r = client.post('/api/auth/login', headers=LOCAL, json={'email': email, 'password': password})
    assert r.status_code == 200, r.text
    return client


def wait(client, aid, ws=None, timeout=60):
    import time
    headers = {'X-CIS-Workspace': ws} if ws else {}
    deadline = time.time() + timeout
    while time.time() < deadline:
        a = client.get('/api/audits/' + aid, headers=headers).json()
        if a['status'] in ('completed', 'failed', 'cancelled'):
            return a
        time.sleep(0.05)
    raise AssertionError('timeout aguardando auditoria')
