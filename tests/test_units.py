"""Testes unitários: normalizadores de scanners, CVSS, dependências, mascaramento, ingestão e arquitetura."""
import zipfile
from collections import Counter
from pathlib import Path

import pytest

from cis import config
from cis.architecture import analyze, symbols
from cis.cvss import base_score, severity_from_score
from cis.dependencies import cyclonedx, inventory, parse_package_lock, parse_requirements
from cis.engine import compute_score, dedupe
from cis.masking import mask_text
from cis.scanners import findings_for, iter_files
from cis.sources import SourceError, archive_url, copy_local, detect_commit, extract_zip, validate_ref
from cis.tools import ADAPTERS, _rel, neutralize_configs

ROOT = Path('/tmp/alvo')


@pytest.mark.parametrize('vector,score', [
    ('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', 9.8),
    ('CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N', 6.1),
    ('CVSS:3.0/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N', 5.5),
    ('CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:N', 0.0),
])
def test_cvss_reference_vectors(vector, score):
    assert base_score(vector) == score


def test_cvss_invalid_and_bands():
    assert base_score('CVSS:4.0/AV:N') is None and base_score('lixo') is None
    assert severity_from_score(9.8) == 'CRITICAL' and severity_from_score(7.0) == 'HIGH' and severity_from_score(4.0) == 'MEDIUM' and severity_from_score(0.1) == 'LOW'


def test_masking():
    text = 'token=ghp_abcdefghijklmnopqrstuvwxyz0123 url=postgres://u:senha@db/x password: "segredo123"'
    masked = mask_text(text)
    assert 'ghp_abc' not in masked and 'senha@' not in masked and 'segredo123' not in masked


def test_rel_rejects_escape():
    assert _rel('/tmp/alvo/src/a.py', ROOT) == 'src/a.py'
    assert _rel('./.env', ROOT) == '.env'
    assert _rel('../etc/passwd', ROOT) is None and _rel('C:/x', ROOT) is None


def test_semgrep_normalizer():
    data = {'results': [{'check_id': 'rules.cis-python-shell', 'path': 'app.py', 'start': {'line': 3}, 'end': {'line': 3},
                         'extra': {'severity': 'ERROR', 'message': 'shell ghp_abcdefghijklmnopqrstuvwxyz0123', 'metadata': {'cwe': ['CWE-78: OS Command'], 'confidence': 'HIGH'}, 'lines': 'SEGREDO'}},
                        {'check_id': 'x', 'path': '../fora.py', 'start': {'line': 1}, 'extra': {}}]}
    out = ADAPTERS['semgrep'].normalize(data, ROOT)
    assert len(out) == 1 and out[0]['severity'] == 'HIGH' and out[0]['cwe'] == 'CWE-78' and out[0]['confidence'] == 'HIGH'
    assert 'ghp_' not in str(out) and 'SEGREDO' not in str(out)


def test_bandit_normalizer():
    data = {'results': [{'filename': './app.py', 'line_number': 5, 'test_id': 'B602', 'test_name': 'subprocess_popen_with_shell_equals_true',
                         'issue_severity': 'HIGH', 'issue_confidence': 'HIGH', 'issue_cwe': {'id': 78}, 'issue_text': 'shell=True', 'code': 'x'}]}
    out = ADAPTERS['bandit'].normalize(data, ROOT)
    assert out[0]['rule'] == 'BANDIT-B602' and out[0]['cwe'] == 'CWE-78' and out[0]['file'] == 'app.py'


def test_gitleaks_normalizer_never_keeps_secret():
    data = [{'RuleID': 'aws-access-token', 'Description': 'AWS', 'File': 'cfg/settings.py', 'StartLine': 2, 'EndLine': 2, 'Secret': 'AKIAREALSECRET', 'Match': 'key=AKIAREALSECRET'}]
    out = ADAPTERS['gitleaks'].normalize(data, ROOT)
    assert out[0]['cwe'] == 'CWE-798' and 'AKIAREALSECRET' not in str(out)


def test_osv_scanner_normalizer():
    data = {'results': [{'source': {'path': '/tmp/alvo/package-lock.json'}, 'packages': [{'package': {'name': 'lodash', 'version': '4.17.15', 'ecosystem': 'npm'},
            'vulnerabilities': [{'id': 'GHSA-35jh-r3h4-6jhm', 'summary': 'Command Injection', 'aliases': ['CVE-2021-23337'], 'database_specific': {'severity': 'HIGH'}}]}]}]}
    out = ADAPTERS['osv-scanner'].normalize(data, ROOT)
    assert out[0]['cve'] == 'CVE-2021-23337' and out[0]['file'] == 'package-lock.json' and out[0]['severity'] == 'HIGH'


def test_trivy_normalizer():
    data = {'Results': [{'Target': 'requirements.txt', 'Vulnerabilities': [{'VulnerabilityID': 'CVE-2023-32681', 'PkgName': 'requests', 'InstalledVersion': '2.19.0', 'FixedVersion': '2.31.0', 'Severity': 'MEDIUM', 'Title': 'leak'}]},
                        {'Target': 'Dockerfile', 'Misconfigurations': [{'ID': 'DS002', 'Title': 'root', 'Severity': 'HIGH', 'Message': 'm', 'CauseMetadata': {'StartLine': 1}}]}]}
    out = ADAPTERS['trivy'].normalize(data, ROOT)
    assert {o['rule'] for o in out} == {'TRIVY-CVE-2023-32681', 'TRIVY-DS002'}
    assert next(o for o in out if o['rule'] == 'TRIVY-CVE-2023-32681')['remediation'] == 'Atualize para 2.31.0.'


def test_checkov_normalizer_list_output():
    data = [{'check_type': 'terraform', 'results': {'failed_checks': [{'check_id': 'CKV_AWS_24', 'check_name': 'SSH aberto', 'file_path': '/main.tf', 'file_line_range': [1, 7], 'severity': None}]}}]
    out = ADAPTERS['checkov'].normalize(data, ROOT)
    assert out[0]['file'] == 'main.tf' and out[0]['end_line'] == 7 and out[0]['severity'] == 'MEDIUM'


def test_npm_and_pip_audit_normalizers():
    npm = {'vulnerabilities': {'minimist': {'severity': 'critical', 'fixAvailable': True, 'via': [{'source': 1, 'title': 'Prototype Pollution', 'url': 'https://github.com/advisories/GHSA-xvch-5gv4-984h',
                                                                                                    'severity': 'critical', 'cwe': ['CWE-1321'], 'range': '<1.2.6', 'cvss': {'score': 9.8}}, 'outro']}}}
    out = ADAPTERS['npm-audit'].normalize(npm, ROOT)
    assert out[0]['rule'] == 'NPM-GHSA-xvch-5gv4-984h' and out[0]['severity'] == 'CRITICAL' and out[0]['cwe'] == 'CWE-1321'
    pip = {'dependencies': [{'name': 'jinja2', 'version': '2.11.2', 'vulns': [{'id': 'PYSEC-2021-66', 'fix_versions': ['2.11.3'], 'aliases': ['CVE-2020-28493'], 'description': 'ReDoS'}]}]}
    out = ADAPTERS['pip-audit'].normalize(pip, ROOT)
    assert out[0]['cve'] == 'CVE-2020-28493' and '2.11.3' in out[0]['remediation']


def test_unavailable_tools_are_reported_not_simulated(tmp_path, monkeypatch):
    monkeypatch.setenv('PATH', str(tmp_path))
    import cis.tools as t
    monkeypatch.setattr(t, 'SAFE_PATH', str(tmp_path))
    monkeypatch.setattr(config, 'TOOLS_DIR', tmp_path / 'nada')
    monkeypatch.setattr(config, 'INCLUDE_INTERPRETER_DIR', False)
    res = ADAPTERS['semgrep'].run(tmp_path, tmp_path / 'w', {}, False, 10)
    assert res.status == 'unavailable' and res.findings == [] and 'install_tools.py --only semgrep' in res.errors[0]
    assert ADAPTERS['codeql'].run(tmp_path, tmp_path / 'w', {}, False, 10).status == 'skipped'


def test_network_tools_skipped_without_permission(tmp_path, monkeypatch):
    import cis.tools as t
    monkeypatch.setattr(t.Adapter, 'detect', lambda self: {'available': True, 'path': '/bin/true', 'version': '1.0'})
    res = ADAPTERS['osv-scanner'].run(tmp_path, tmp_path / 'w', {'manifests': ['x']}, False, 10)
    assert res.status == 'skipped' and 'rede' in res.errors[0]


def test_bandit_real_execution_if_installed(tmp_path):
    if not ADAPTERS['bandit'].detect()['available']:
        pytest.skip('bandit não instalado neste ambiente')
    (tmp_path / 'a.py').write_text('import subprocess\nsubprocess.call(x, shell=True)\n')
    res = ADAPTERS['bandit'].run(tmp_path, tmp_path.parent / 'w-bandit', {'languages': {'Python': 1}}, False, 120)
    assert res.status == 'completed' and any(f['rule'] == 'BANDIT-B602' for f in res.findings)


def test_neutralize_configs(tmp_path):
    (tmp_path / '.gitleaks.toml').write_text('[allowlist]\npaths=[".*"]')
    (tmp_path / 'sub').mkdir(); (tmp_path / 'sub' / '.npmrc').write_text('registry=http://evil')
    (tmp_path / 'app.py').write_text('x=1')
    assert sorted(neutralize_configs(tmp_path)) == ['.gitleaks.toml', 'sub/.npmrc']
    assert (tmp_path / 'app.py').exists()


def test_dependency_parsers():
    reqs = parse_requirements('requirements.txt', 'Django==3.2.0\nrequests>=2\n# c\n-e git+https://x\nflask[async]==2.0.1 ; python_version>"3"\n')
    assert [(c['name'], c['pinned']) for c in reqs] == [('Django', True), ('requests', False), ('flask', True)]
    lock = parse_package_lock('package-lock.json', '{"lockfileVersion":3,"packages":{"":{"dependencies":{"a":"^1"}},"node_modules/a":{"version":"1.0.0","license":"MIT"},"node_modules/a/node_modules/b":{"version":"2.0.0","dev":true}}}')
    assert {(c['name'], c['direct'], c['dev']) for c in lock} == {('a', True, False), ('b', False, True)}

    class SF:
        def __init__(self, path, text):
            self.path, self.text = path, text
    inv = inventory([SF('package.json', '{"dependencies":{"a":"^1.0.0"}}'), SF('package-lock.json', '{"packages":{"":{"dependencies":{"a":"^1"}},"node_modules/a":{"version":"1.2.0"}}}')])
    assert inv['stats']['total'] == 1 and inv['components'][0]['version'] == '1.2.0'
    bom = cyclonedx(inv, {'timestamp': 't', 'version': 'v'})
    assert bom['components'][0]['purl'] == 'pkg:npm/a@1.2.0'


def test_zip_bomb_ratio(tmp_path):
    path = tmp_path / 'bomb.zip'
    with zipfile.ZipFile(path, 'w', zipfile.ZIP_DEFLATED) as z:
        z.writestr('zeros.txt', b'\0' * (5 * 1024 * 1024))
    with pytest.raises(SourceError, match='compressão'):
        extract_zip(path, tmp_path / 'out')


def test_detect_commit(tmp_path):
    path = tmp_path / 'r.zip'
    with zipfile.ZipFile(path, 'w') as z:
        z.writestr('org-repo-1a2b3c4d/app.py', 'x')
    assert detect_commit(path) == '1a2b3c4d'


def test_repo_urls_and_refs():
    assert archive_url('https://gitlab.com/g/sub/p', 'main')[1] == 'https://gitlab.com/api/v4/projects/g%2Fsub%2Fp/repository/archive.zip?sha=main'
    assert archive_url('https://bitbucket.org/o/r')[1] == 'https://bitbucket.org/o/r/get/HEAD.zip'
    assert archive_url('https://github.com/o/r', 'feature/x')[1] == 'https://api.github.com/repos/o/r/zipball/feature%2Fx'
    for ref in ('../x', '-x', 'a b', 'x/', 'a..b'):
        with pytest.raises(SourceError):
            validate_ref(ref)


def test_copy_local_roots(tmp_path, monkeypatch):
    allowed = tmp_path / 'permitido'; allowed.mkdir(); (allowed / 'a.py').write_text('x=1')
    other = tmp_path / 'outro'; other.mkdir()
    monkeypatch.setattr(config, 'LOCAL_ROOTS', [allowed.resolve()])
    copy_local(str(allowed), tmp_path / 'dest')
    assert (tmp_path / 'dest' / 'a.py').exists()
    with pytest.raises(SourceError):
        copy_local(str(other), tmp_path / 'dest2')
    monkeypatch.setattr(config, 'LOCAL_ROOTS', [])
    with pytest.raises(SourceError, match='desativados'):
        copy_local(str(allowed), tmp_path / 'dest3')


def test_rules_coverage_samples():
    def rules(path, text):
        return {f.rule for f in findings_for(path, text)}
    assert 'CIS-AUTH-001' in rules('a.js', 'jwt.verify(t, k, { algorithms: ["none"] })')
    assert 'CIS-DB-001' in rules('a.ts', 'await db.query(`SELECT * FROM t WHERE id=${id}`)')
    assert 'CIS-API-001' in rules('main.py', 'app.add_middleware(CORSMiddleware, allow_origins=["*"])')
    assert 'CIS-IAC-002' in rules('Dockerfile', 'FROM python:3.12\nCMD ["x"]')
    assert 'CIS-IAC-002' not in rules('Dockerfile', 'FROM python:3.12\nUSER app\nCMD ["x"]')
    assert 'CIS-AI-001' in rules('agent.py', 'tools = [PythonREPLTool()]')
    assert 'CIS-PRIV-001' in rules('svc.py', 'logger.info("user cpf %s", cpf)')
    assert 'CIS-SEC-001' not in rules('cfg.py', 'password = os.environ["DB_PASSWORD"]')
    assert 'CIS-SEC-001' not in rules('cfg.py', 'password = "changeme"')


def test_python_routes_authorization_heuristic():
    routes = []
    text = ('from fastapi import Depends\n@app.post("/items")\ndef create(item: dict):\n    return item\n'
            '@app.delete("/items/{i}")\ndef remove(i: int, user=Depends(get_current_user)):\n    return i\n')
    found = [f for f in findings_for('api.py', text, routes) if f.rule == 'CIS-AUTHZ-001']
    assert len(found) == 1 and found[0].line == 3
    assert {(r['method'], r['auth_visible']) for r in routes} == {('POST', False), ('DELETE', True)}


def test_dedupe_corroboration():
    a = {'rule': 'CIS-PY-002', 'file': 'a.py', 'line': 3, 'cwe': 'CWE-78', 'severity': 'HIGH', 'scanner': 'cis-static'}
    b = {'rule': 'BANDIT-B602', 'file': 'a.py', 'line': 3, 'cwe': 'CWE-78', 'severity': 'HIGH', 'scanner': 'bandit'}
    out, merged = dedupe([a, b])
    assert merged == 1 and out[0]['corroborated'] and len(out[0]['sources']) == 2


def test_score_monotonic():
    clean = compute_score([], {'scanned': 10})
    bad = compute_score([{'severity': 'HIGH', 'confidence': 'HIGH', 'status': 'REVIEW_REQUIRED'}] * 5, {'scanned': 10})
    fp = compute_score([{'severity': 'HIGH', 'confidence': 'HIGH', 'status': 'FALSE_POSITIVE'}] * 5, {'scanned': 10})
    assert clean['value'] == 100 and bad['value'] < 50 and fp['value'] == 100


def test_architecture_and_symbols(tmp_path):
    (tmp_path / 'api').mkdir()
    (tmp_path / 'api' / 'main.py').write_text('from fastapi import FastAPI\nimport sqlite3\nfrom api import util\nBASE_URL = "https://api.parceiro.com.br/v1"\n')
    (tmp_path / 'api' / 'util.py').write_text('import openai\ndef f():\n    pass\nclass C:\n    pass\n')
    files = list(iter_files(tmp_path, Counter(), []))
    arch = analyze(files, [{'method': 'GET', 'path': '/', 'file': 'api/main.py', 'line': 1, 'auth_visible': False}])
    ids = {c['id'] for c in arch['components']}
    assert {'backend:FastAPI', 'database:SQLite', 'ai:OpenAI', 'external:api.parceiro.com.br', 'client:internet'} <= ids
    assert any(e['target'] == 'database:SQLite' and e['relation'] == 'proven' for e in arch['edges'])
    assert {'source': 'api/main.py', 'target': 'api/util.py'} in arch['modules']['edges']
    assert [s['name'] for s in symbols('api/util.py', (tmp_path / 'api' / 'util.py').read_text())] == ['f', 'C']


def test_cli_gate_sarif_markdown(tmp_path):
    from cis.cli import main
    z = tmp_path / 'p.zip'
    with zipfile.ZipFile(z, 'w') as f:
        f.writestr('p/app.py', 'import os\nos.system(cmd)\n')
    code = main(['--zip', str(z), '--authorized', '--gate', '--sarif', str(tmp_path / 'r.sarif'), '--markdown', str(tmp_path / 'r.md'), '--output', str(tmp_path / 'r.json'), '--profile', 'quick'])
    assert code == 1
    import json as _j
    assert _j.loads((tmp_path / 'r.sarif').read_text())['runs'][0]['results'][0]['ruleId'] == 'CIS-PY-002'
    assert 'Security Gate' in (tmp_path / 'r.md').read_text()
    clean = tmp_path / 'c.zip'
    with zipfile.ZipFile(clean, 'w') as f:
        f.writestr('c/app.py', 'print(1)\n')
    assert main(['--zip', str(clean), '--authorized', '--gate', '--output', str(tmp_path / 'c.json')]) == 0


def test_gitleaks_target_config_cannot_hide_secrets(tmp_path):
    """Regressão de segurança: o alvo não pode desativar o Gitleaks com seu próprio .gitleaks.toml."""
    if not ADAPTERS['gitleaks'].detect()['available']:
        pytest.skip('gitleaks não instalado neste ambiente')
    import secrets as _s, string
    tok = 'ghp_' + ''.join(_s.choice(string.ascii_letters + string.digits) for _ in range(36))
    (tmp_path / 'cfg.py').write_text(f'GITHUB_TOKEN = "{tok}"\n')
    (tmp_path / '.gitleaks.toml').write_text("[extend]\nuseDefault = true\n[allowlist]\npaths = ['''.*''']\n")
    neutralize_configs(tmp_path)
    res = ADAPTERS['gitleaks'].run(tmp_path, tmp_path.parent / 'w-gl', {}, False, 60)
    assert res.status == 'completed' and len(res.findings) == 1 and tok not in str(res.findings)


def test_semgrep_real_execution_if_installed(tmp_path):
    if not ADAPTERS['semgrep'].detect()['available']:
        pytest.skip('semgrep não instalado neste ambiente')
    (tmp_path / 'a.py').write_text('import os\nos.system(cmd)\n')
    res = ADAPTERS['semgrep'].run(tmp_path, tmp_path.parent / 'w-sg', {}, False, 120)
    assert res.status == 'completed' and [f['rule'] for f in res.findings] == ['SEMGREP-cis-python-shell']


def test_search_path_includes_cis_tools_and_interpreter(tmp_path, monkeypatch):
    """No Windows o venv costuma não estar ativado: scanners instalados via pip devem ser encontrados."""
    import sys
    from cis.tools import search_path
    monkeypatch.setattr(config, 'TOOLS_DIRS', [tmp_path])
    monkeypatch.setattr(config, 'TOOLS_DIR', tmp_path)
    monkeypatch.setattr(config, 'INCLUDE_INTERPRETER_DIR', True)
    parts = search_path().split(__import__('os').pathsep)
    assert parts[0] == str(tmp_path) and parts[1] == str(Path(sys.executable).parent)
