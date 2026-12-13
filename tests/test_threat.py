"""Rastreamento de dados (taint), modelagem de ameaças, caminhos de ataque e IA de análise."""
import io
import json
import zipfile

from cis import taint, threat
from conftest import LOCAL, wait

VULN = '''from flask import request, render_template_string
import os, sqlite3, pickle


def connect():
    return sqlite3.connect("app.db")


@app.route("/search", methods=["GET"])
def search():
    term = request.args.get("q")
    db = connect()
    return db.execute("SELECT * FROM p WHERE n LIKE '%" + term + "%'").fetchall()


@app.route("/run", methods=["POST"])
def run():
    host = request.form["host"]
    os.system("ping -c1 " + host)
    return "ok"


@app.route("/render", methods=["POST"])
def render():
    return render_template_string(request.data)


@app.route("/download", methods=["GET"])
def download():
    name = request.args.get("f")
    return open("/data/" + name).read()


@app.route("/safe", methods=["POST"])
def safe():
    n = int(request.form["n"])
    os.system("echo %d" % n)
    return "ok"
'''


def test_taint_sources_sinks_and_sanitizer():
    flows = taint.analyze('app.py', VULN)
    by_sink = {f['sink']: f for f in flows}
    assert set(by_sink) == {'sql', 'os-command', 'ssti', 'path'}  # 'safe' é sanitizado por int()
    assert by_sink['os-command']['source_kind'] == 'request'
    assert by_sink['sql']['severity'] == 'CRITICAL'
    # a função safe() não gera fluxo (int() remove o taint)
    assert all(f['function'] != 'safe' for f in flows)


def test_taint_requires_source():
    clean = 'import os\ndef f():\n    os.system("ls -la")\n'
    assert taint.analyze('a.py', clean) == []


def test_threat_model_builds_attack_paths():
    arch = {'components': [{'id': 'database:SQLite', 'type': 'database', 'label': 'SQLite', 'boundary': 'dados', 'files': ['app.py']}],
            'trust_boundaries': ['internet', 'aplicação', 'dados'], 'entry_points': []}
    flows = taint.analyze('app.py', VULN)
    routes = [{'method': 'POST', 'path': '/run', 'file': 'app.py', 'line': 19, 'auth_visible': False},
              {'method': 'GET', 'path': '/search', 'file': 'app.py', 'line': 10, 'auth_visible': False}]
    findings = [{'id': 'a' * 20, 'file': 'app.py', 'line': 21, 'severity': 'CRITICAL', 'category': 'Código', 'cwe': 'CWE-78', 'title': 'cmd', 'status': 'REVIEW_REQUIRED'}]
    tm = threat.analyze(findings, arch, flows, routes)
    assert tm['summary']['risk_rating'] == 'crítico'
    assert tm['summary']['confirmed_exploitable'] >= 3
    first = tm['attack_paths'][0]
    assert first['unauthenticated'] and len(first['steps']) == 3 and first['kind'] == 'fluxo-confirmado'
    assert 'Nenhum ataque foi executado' in tm['disclaimer']


def _upload(client, files, **params):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w') as z:
        for n, c in files.items():
            z.writestr(n, c)
    h = {**LOCAL, 'X-CIS-Authorized': '1', 'Content-Type': 'application/zip'}
    r = client.post('/api/audits/zip', headers=h, params={'profile': 'standard', **params}, content=buf.getvalue())
    assert r.status_code == 202, r.text
    return wait(client, r.json()['id'])


def test_pipeline_attaches_taint_and_threat(client):
    a = _upload(client, {'app.py': VULN})
    res = a['result']
    assert res['threat_model']['summary']['confirmed_exploitable'] >= 3
    assert any(f.get('taint') for f in res['findings'])
    # endpoint do modelo de ameaças
    tm = client.get(f"/api/audits/{a['id']}/threat").json()
    assert tm['summary']['attack_paths'] >= 3 and tm['data_flows']
    # relatório de ataque
    r = client.get(f"/api/audits/{a['id']}/report", params={'kind': 'threat', 'format': 'md'})
    assert r.status_code == 200 and 'Caminhos de ataque' in r.text and 'Nenhum ataque foi executado' in r.text
    # caminho confirmado deve elevar confiança do achado de comando
    cmd = next(f for f in res['findings'] if f['rule'] == 'CIS-PY-002')
    assert cmd['confidence'] == 'HIGH' and cmd['taint']['source_kind'] == 'request'


def test_path_traversal_from_taint(client):
    a = _upload(client, {'app.py': VULN})
    assert any(f['rule'] == 'CIS-PY-020' and f['cwe'] == 'CWE-22' for f in a['result']['findings'])


def test_copilot_attack_intent(client):
    a = _upload(client, {'app.py': VULN})
    r = client.post('/api/copilot', headers=LOCAL, json={'audit_id': a['id'], 'question': 'Quais os caminhos de ataque e como me invadiriam?'}).json()
    assert r['intent'] == 'attack'
    assert 'fundamentados em evidência' in r['answer'] and 'nenhum ataque foi executado' in r['answer'].lower()
    assert r['citations']


def test_ai_analysis_narrative_and_triage(client, monkeypatch):
    from cis import ai
    a = _upload(client, {'app.py': VULN})
    captured = {}

    def fake_chat(provider, model, system, user, max_tokens, settings, purpose='copilot', audit_id=None):
        captured[purpose] = {'system': system, 'user': user}
        fid = a['result']['findings'][0]['id']
        if purpose == 'triage':
            return f'[{fid}] VEREDITO: provável VP — fluxo confirmado.', {'prompt_tokens': 1, 'completion_tokens': 1, 'estimated': False, 'provider': provider, 'model': model}
        return 'Diagnóstico ofensivo analítico.', {'prompt_tokens': 1, 'completion_tokens': 1, 'estimated': False, 'provider': provider, 'model': model}

    monkeypatch.setattr(ai, 'chat', fake_chat)
    client.put('/api/settings/ai', headers=LOCAL, json={'provider': 'ollama'})
    n = client.post('/api/ai/analysis', headers=LOCAL, json={'audit_id': a['id'], 'kind': 'narrative'}).json()
    assert n['kind'] == 'narrative' and n['verification']['code_sent'] is False
    assert 'red team' in captured['attack-narrative']['system'] and 'NÃO executa ataques' in captured['attack-narrative']['system']
    assert '"trecho"' not in captured['attack-narrative']['user']  # código não enviado por padrão
    t = client.post('/api/ai/analysis', headers=LOCAL, json={'audit_id': a['id'], 'kind': 'triage'}).json()
    assert t['kind'] == 'triage' and list(t['verdicts'].values())[0] == 'likely_tp'
    assert 'decisão humana' in t['note']


def test_ai_analysis_requires_provider(client):
    a = _upload(client, {'app.py': VULN})
    r = client.post('/api/ai/analysis', headers=LOCAL, json={'audit_id': a['id'], 'kind': 'narrative'})
    assert r.status_code == 400 and 'provedor' in r.json()['detail']
