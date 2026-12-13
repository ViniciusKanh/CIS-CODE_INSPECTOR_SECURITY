"""Fila durável e workers separados (escalabilidade horizontal no mesmo volume de dados)."""
import io
import threading
import zipfile

from cis import config, jobs, store
from conftest import LOCAL, wait, login


def _zip():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w') as z:
        z.writestr('app.py', 'import os\nos.system(cmd)\n')
    return buf.getvalue()


def _post(client):
    h = {**LOCAL, 'X-CIS-Authorized': '1', 'Content-Type': 'application/zip'}
    r = client.post('/api/audits/zip', headers=h, params={'profile': 'quick'}, content=_zip())
    assert r.status_code == 202, r.text
    return r.json()['id']


def test_api_without_embedded_worker_only_enqueues_and_worker_executes(data_dir, monkeypatch):
    from fastapi.testclient import TestClient
    from cis.api import app
    from conftest import login
    monkeypatch.setattr(config, 'EMBEDDED_WORKER', False)
    with TestClient(app) as c:
        login(c)
        aid = _post(c)
        assert c.get(f'/api/audits/{aid}').json()['status'] == 'queued'
        assert c.get('/api/health').json()['queue']['queued'] == 1
        worker = jobs.JobManager(workers=2, name='teste')
        worker.start()
        try:
            a = wait(c, aid)
        finally:
            worker.stop()
        assert a['status'] == 'completed' and a['worker'].startswith('teste#') and 'spec' not in a


def test_queue_survives_restart_and_stale_running_fails(data_dir):
    store.init_all()
    store.create('a' * 32, 'x', ws='real')
    store.save_spec('a' * 32, {'audit_id': 'a' * 32, 'ws': 'real', 'kind': 'zip'}, ws='real')
    store.create('b' * 32, 'y', ws='real')
    store.save_spec('b' * 32, {'audit_id': 'b' * 32, 'ws': 'real', 'kind': 'zip'}, ws='real')
    assert store.claim_next('w1', ws='real')['audit_id'] == 'a' * 32
    with store.connect('real') as db:
        db.execute("UPDATE audits SET heartbeat='2000-01-01T00:00:00+00:00' WHERE id=?", ('a' * 32,))
    store.init_all()  # "reinício"
    assert store.get('a' * 32, ws='real')['status'] == 'failed'   # em execução sem batimento
    assert store.get('b' * 32, ws='real')['status'] == 'queued'   # continua na fila


def test_claim_is_exclusive_under_concurrency(data_dir):
    store.init_all()
    ids = [f'{i:032x}' for i in range(1, 21)]
    for i in ids:
        store.create(i, 's', ws='real')
        store.save_spec(i, {'audit_id': i, 'ws': 'real'}, ws='real')
    got, lock = [], threading.Lock()

    def worker(n):
        while True:
            spec = store.claim_next(f'w{n}', ws='real')
            if spec is None:
                if store.count_pending(ws='real') == 0:
                    return
                continue
            with lock:
                got.append(spec['audit_id'])

    threads = [threading.Thread(target=worker, args=(n,)) for n in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    assert sorted(got) == ids  # cada auditoria reservada exatamente uma vez


def test_cancel_queued_and_queue_limit(data_dir, monkeypatch):
    from fastapi.testclient import TestClient
    from cis.api import app
    monkeypatch.setattr(config, 'EMBEDDED_WORKER', False)
    monkeypatch.setattr(config, 'MAX_QUEUE', 2)
    with TestClient(app) as c:
        from conftest import login as _login; _login(c)
        a1, a2 = _post(c), _post(c)
        h = {**LOCAL, 'X-CIS-Authorized': '1', 'Content-Type': 'application/zip'}
        assert c.post('/api/audits/zip', headers=h, content=_zip()).status_code == 429
        assert c.post(f'/api/audits/{a1}/cancel', headers=LOCAL).status_code == 200
        assert c.get(f'/api/audits/{a1}').json()['status'] == 'cancelled'
        assert store.claim_next('w', ws='real')['audit_id'] == a2
