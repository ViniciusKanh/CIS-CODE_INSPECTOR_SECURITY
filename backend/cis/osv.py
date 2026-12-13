"""Cliente da API pública OSV (https://osv.dev) para dependências com versão fixada.

Privacidade: somente nome, versão e ecossistema dos pacotes são enviados — nunca
código-fonte. A consulta exige ``privacy.allow_network=True`` e opção explícita na
auditoria. Host fixo (api.osv.dev), sem redirecionamentos, resposta limitada.
"""
import json
import urllib.error
import urllib.request

from . import config
from .cvss import base_score, severity_from_score
from .models import Finding

HOST = 'https://api.osv.dev'
MAX_RESPONSE = 8 * 1024 * 1024
MAX_DETAILS = 300


class OSVError(RuntimeError):
    pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise OSVError('Redirecionamento bloqueado.')


def _post(path, payload, timeout=30):
    return _request(urllib.request.Request(HOST + path, data=json.dumps(payload).encode(), headers={'Content-Type': 'application/json', 'User-Agent': f'CIS/{config.VERSION}'}), timeout)


def _get(path, timeout=30):
    return _request(urllib.request.Request(HOST + path, headers={'User-Agent': f'CIS/{config.VERSION}'}), timeout)


def _request(req, timeout):
    handlers = [] if config.USE_SYSTEM_PROXY else [urllib.request.ProxyHandler({})]
    opener = urllib.request.build_opener(*handlers, _NoRedirect())
    try:
        with opener.open(req, timeout=timeout) as response:
            raw = response.read(MAX_RESPONSE + 1)
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise OSVError(f'Falha ao consultar OSV: {type(exc).__name__}') from exc
    if len(raw) > MAX_RESPONSE:
        raise OSVError('Resposta OSV acima do limite.')
    return json.loads(raw)


def _severity(vuln):
    """Prioriza vetor CVSS v3 (calculado); depois severidade declarada pela base (GHSA)."""
    for s in vuln.get('severity') or []:
        if s.get('type') == 'CVSS_V3':
            score = base_score(s.get('score', ''))
            if score is not None:
                return severity_from_score(score), f'{score} ({s["score"]})', 'cvss'
    declared = str((vuln.get('database_specific') or {}).get('severity', '')).upper()
    mapping = {'CRITICAL': 'CRITICAL', 'HIGH': 'HIGH', 'MODERATE': 'MEDIUM', 'MEDIUM': 'MEDIUM', 'LOW': 'LOW'}
    if declared in mapping:
        return mapping[declared], '', 'declared'
    return 'MEDIUM', '', 'unknown'


def _fixed_versions(vuln, name):
    fixed = set()
    for aff in vuln.get('affected') or []:
        if (aff.get('package') or {}).get('name', '').lower() != name.lower():
            continue
        for rng in aff.get('ranges') or []:
            for ev in rng.get('events') or []:
                if ev.get('fixed'):
                    fixed.add(ev['fixed'])
    return sorted(fixed)


def query(components, emit=None):
    """Consulta OSV em lote. Retorna (vulnerabilidades, achados, avisos)."""
    targets = [c for c in components if c.get('pinned') and c.get('version') and c['ecosystem'] in {'PyPI', 'npm', 'Go', 'crates.io', 'Maven', 'Packagist', 'RubyGems'}][:1000]
    if not targets:
        return [], [], ['Nenhuma dependência com versão fixada para consultar no OSV.']
    batch = _post('/v1/querybatch', {'queries': [{'package': {'name': c['name'], 'ecosystem': c['ecosystem']}, 'version': c['version']} for c in targets]})
    pairs = []
    for comp, res in zip(targets, batch.get('results') or []):
        for v in (res or {}).get('vulns') or []:
            if v.get('id'):
                pairs.append((comp, v['id']))
    warnings = []
    details = {}
    for vid in sorted({vid for _, vid in pairs})[:MAX_DETAILS]:
        try:
            details[vid] = _get(f'/v1/vulns/{vid}')
        except OSVError as exc:
            warnings.append(f'Detalhe indisponível para {vid}: {exc}')
    if len({vid for _, vid in pairs}) > MAX_DETAILS:
        warnings.append(f'Mais de {MAX_DETAILS} vulnerabilidades; detalhes truncados.')
    vulns, findings = [], []
    for comp, vid in pairs:
        d = details.get(vid, {'id': vid})
        sev, cvss, basis = _severity(d)
        aliases = [a for a in d.get('aliases') or [] if a.startswith('CVE-')]
        cwe = next((c for c in ((d.get('database_specific') or {}).get('cwe_ids') or []) if str(c).startswith('CWE-')), 'CWE-1395')
        fixed = _fixed_versions(d, comp['name'])
        summary = (d.get('summary') or d.get('details') or 'Vulnerabilidade conhecida')[:300]
        vulns.append({'id': vid, 'aliases': aliases, 'package': comp['name'], 'version': comp['version'], 'ecosystem': comp['ecosystem'], 'severity': sev,
                      'cvss': cvss, 'severity_basis': basis, 'summary': summary, 'fixed': fixed, 'manifest': comp['manifest'], 'purl_ref': comp['purl'] + f'#{comp["manifest"]}'})
        findings.append(Finding(
            rule=f'OSV-{vid}', title=f'{comp["name"]} {comp["version"]}: {summary[:140]}', severity=sev, category='Dependências', file=comp['manifest'],
            line=comp.get('line') or 1, cwe=cwe, evidence=f'{comp["ecosystem"]} {comp["name"]}@{comp["version"]} corresponde a {vid} na base OSV.',
            remediation=(f'Atualize para {", ".join(fixed[:3])} ou superior, conforme compatibilidade.' if fixed else 'Não há versão corrigida registrada; avalie mitigação ou substituição.'),
            confidence='HIGH', scanner='osv-api', description=summary, impact='Depende do uso da biblioteca no projeto; verifique se o código vulnerável é alcançável.',
            conditions='Componente vulnerável incluído e funcionalidade afetada utilizada.', cve=', '.join(aliases[:3]), agent='Dependency Inspector',
            tests='Atualizar a dependência e executar a suíte de regressão; reexecutar a consulta OSV.', references=(f'https://osv.dev/vulnerability/{vid}',),
            cvss=cvss).to_dict())
    if emit:
        emit(f'OSV: {len(targets)} pacotes consultados, {len(vulns)} vulnerabilidades associadas.')
    return vulns, findings, warnings
