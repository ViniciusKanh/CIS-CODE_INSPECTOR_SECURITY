"""Pipeline de auditoria do CIS (14 etapas).

O pipeline é determinístico: o resultado depende apenas do snapshot analisado, do
perfil, das ferramentas efetivamente executadas e (se autorizado) das bases
públicas consultadas. Toda etapa emite eventos reais pelo ``Context``.
"""
from __future__ import annotations

import hashlib
import math
import shutil
import tempfile
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

from . import config, architecture, dependencies, osv, threat
from .agents import AGENTS, profile_plan
from .masking import mask_lines
from .models import SEVERITIES, severity_rank
from .scanners import iter_files, scan_files, secret_lines, TEST_PATH
from .tools import ADAPTERS, neutralize_configs

STAGES = [
    ('intake', 'Recebimento seguro do código', 'Orchestrator'),
    ('inventory', 'Inventário tecnológico', 'Architecture Inspector'),
    ('scope', 'Identificação do escopo', 'Orchestrator'),
    ('plan', 'Planejamento da auditoria', 'Orchestrator'),
    ('static', 'Análise estática', 'Static Code Inspector'),
    ('scanners', 'Execução de scanners disponíveis', 'Orchestrator'),
    ('context', 'Análise contextual', 'Architecture Inspector'),
    ('consolidate', 'Consolidação dos resultados', 'Orchestrator'),
    ('dedup', 'Deduplicação', 'Evidence Validator'),
    ('validate', 'Validação de evidências', 'Evidence Validator'),
    ('classify', 'Classificação de riscos', 'Orchestrator'),
    ('recommend', 'Geração de recomendações', 'Remediation Advisor'),
    ('report', 'Produção do relatório', 'Report Generator'),
    ('persist', 'Persistência dos resultados', 'Report Generator'),
]
STAGE_INDEX = {s[0]: i for i, s in enumerate(STAGES)}
SEV_WEIGHT = {'CRITICAL': 25, 'HIGH': 10, 'MEDIUM': 4, 'LOW': 1, 'INFO': 0}
CONF_FACTOR = {'HIGH': 1.0, 'MEDIUM': 0.7, 'LOW': 0.4}
CONF_ORDER = ['LOW', 'MEDIUM', 'HIGH']


class Cancelled(Exception):
    pass


class Context:
    """Canal de eventos e cancelamento. Implementações: silenciosa (CLI) e persistente (worker)."""

    def __init__(self):
        self.agent_stats = defaultdict(lambda: {'events': 0, 'findings': 0, 'duration': 0.0, 'status': 'waiting'})

    def emit(self, kind, message, stage=None, agent=None, data=None):
        if agent:
            self.agent_stats[agent]['events'] += 1

    def progress(self, stage):
        pass

    def cancelled(self) -> bool:
        return False

    def check(self):
        if self.cancelled():
            raise Cancelled()


def fingerprint(finding, line_text: str):
    normalized = ' '.join(line_text.split())[:500]
    return hashlib.sha256(f'{finding["rule"]}|{finding["file"]}|{hashlib.sha1(normalized.encode()).hexdigest()}'.encode()).hexdigest()[:20]


def compute_score(findings, coverage):
    """Indicador heurístico de postura (0–100). Metodologia em docs/SECURITY_SCORE.md."""
    open_f = [f for f in findings if f.get('status') not in {'FALSE_POSITIVE', 'FIXED'}]
    penalty = sum(SEV_WEIGHT.get(f['severity'], 0) * CONF_FACTOR.get(f.get('confidence', 'MEDIUM'), 0.7) for f in open_f)
    value = round(100 * math.exp(-penalty / 60))
    grade = 'A' if value >= 90 else 'B' if value >= 75 else 'C' if value >= 60 else 'D' if value >= 40 else 'E' if value >= 20 else 'F'
    scanned = coverage.get('scanned', 0)
    considered = scanned + coverage.get('unsupported', 0) + coverage.get('oversized', 0) + coverage.get('unreadable', 0)
    file_cov = round(scanned / considered, 3) if considered else 0.0
    return {'value': value, 'grade': grade, 'penalty': round(penalty, 2), 'file_coverage': file_cov,
            'method': 'score = 100 × e^(−Σ(peso_gravidade × fator_confiança)/60); pesos C=25 H=10 M=4 L=1 I=0; confiança H=1,0 M=0,7 L=0,4; exclui falsos positivos e corrigidos.',
            'disclaimer': 'Indicador heurístico de priorização. Não é garantia nem certificação de segurança; depende da cobertura efetiva da análise.'}


def _snapshot(files, dest: Path, limit: int):
    dest.mkdir(parents=True, exist_ok=True)
    total = 0; saved = []
    for sf in files:
        size = len(sf.text.encode('utf-8'))
        if total + size > limit:
            break
        target = dest / sf.path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(sf.text, encoding='utf-8')
        total += size; saved.append(sf.path)
    return saved, total


def dedupe(findings):
    groups = {}
    order = []
    for f in findings:
        cwe = f.get('cwe') or ''
        key = (f['file'], f['line'], cwe if cwe.startswith('CWE-') and cwe != 'CWE-1395' else f['rule'])
        if key not in groups:
            groups[key] = []; order.append(key)
        groups[key].append(f)
    out, merged = [], 0
    for key in order:
        items = groups[key]
        items.sort(key=lambda f: (severity_rank(f['severity']), f.get('scanner') != 'cis-static'))
        main = dict(items[0])
        main['sources'] = sorted({f"{f.get('scanner')}:{f['rule']}" for f in items})
        scanners = {f.get('scanner') for f in items}
        main['corroborated'] = len(scanners) > 1
        if len(items) > 1:
            merged += len(items) - 1
        out.append(main)
    return out, merged


def validate(findings, files_by_path, retain_snippet: bool):
    secret_map = {}
    for f in findings:
        sf = files_by_path.get(f['file'])
        checks, notes = [], []
        line_text = ''
        if sf is None:
            checks.append({'check': 'arquivo no escopo', 'ok': False})
            notes.append('Arquivo não encontrado entre os arquivos lidos (pode ser manifesto/lockfile não textual ou fora dos limites).')
        else:
            checks.append({'check': 'arquivo no escopo', 'ok': True})
            lines = sf.text.splitlines()
            in_range = 1 <= f['line'] <= max(len(lines), 1)
            checks.append({'check': 'linha existente', 'ok': in_range})
            if in_range and lines:
                line_text = lines[f['line'] - 1]
                if retain_snippet:
                    if sf.path not in secret_map:
                        secret_map[sf.path] = set(secret_lines(sf.path, sf.text))
                    start = max(1, f['line'] - 4); end = min(len(lines), max(f['line'], f.get('end_line') or f['line']) + 4)
                    masked = mask_lines(lines, secret_map[sf.path])
                    f['snippet'] = {'start': start, 'lines': [l[:400] for l in masked[start - 1:end]]}
                low = line_text.lower()
                if any(tag in low for tag in ('nosec', 'noqa', 'nosemgrep', 'gitleaks:allow', 'eslint-disable')):
                    notes.append('Há comentário de supressão na linha; supressões não são consideradas prova de segurança.')
                    checks.append({'check': 'supressão declarada', 'ok': False})
        if TEST_PATH.search(f['file']):
            notes.append('Arquivo de teste, exemplo ou documentação: risco provavelmente menor; avalie se é distribuído.')
            f['confidence'] = 'LOW'
        if f.get('corroborated'):
            checks.append({'check': 'corroborado por múltiplas ferramentas', 'ok': True})
            idx = min(CONF_ORDER.index(f.get('confidence', 'MEDIUM')) + 1, 2)
            f['confidence'] = CONF_ORDER[idx]
        verified = all(c['ok'] for c in checks if c['check'] in ('arquivo no escopo', 'linha existente'))
        if not verified and f.get('confidence') == 'HIGH' and f.get('scanner') not in {'osv-api', 'osv-scanner', 'npm-audit', 'pip-audit', 'trivy'}:
            f['confidence'] = 'MEDIUM'
        f['validation'] = {'evidence_verified': verified, 'checks': checks, 'notes': notes, 'validator': 'Evidence Validator (determinístico)',
                           'state_note': 'Estado inicial "Revisão necessária": confirmação exige análise humana.'}
        f['fingerprint'] = fingerprint(f, line_text)
    return findings


def classify(findings):
    for f in findings:
        risk = SEV_WEIGHT.get(f['severity'], 0) * CONF_FACTOR.get(f.get('confidence', 'MEDIUM'), 0.7)
        f['risk_score'] = round(risk, 2)
        f['priority'] = 'P1' if risk >= 10 else 'P2' if risk >= 4 else 'P3' if risk >= 1 else 'P4'
    findings.sort(key=lambda f: (-f['risk_score'], severity_rank(f['severity']), f['file'], f['line']))
    return findings


def recommendations(findings, limit=10):
    from .remediation import supports
    groups = defaultdict(list)
    for f in findings:
        groups[f['rule']].append(f)
    recs = []
    for rule, items in groups.items():
        top = items[0]
        risk = sum(f['risk_score'] for f in items)
        recs.append({'rule': rule, 'title': top['title'], 'severity': top['severity'], 'occurrences': len(items), 'risk': round(risk, 2),
                     'priority': min(f['priority'] for f in items), 'files': sorted({f['file'] for f in items})[:5], 'remediation': top['remediation'],
                     'cwe': top.get('cwe'), 'patch_available': supports(rule), 'finding_ids': [f['id'] for f in items][:50]})
    recs.sort(key=lambda r: (-r['risk'], severity_rank(r['severity'])))
    return recs[:limit]


def run_pipeline(root: Path, options: dict, ctx: Context | None = None, meta: dict | None = None):
    ctx = ctx or Context()
    meta = meta or {}
    started = time.monotonic()
    plan = profile_plan(options.get('profile', 'standard'), options.get('agents'), options.get('scanners'))
    allow_network = bool(options.get('allow_network'))
    timeout = int(options.get('tool_timeout') or config.TOOL_TIMEOUT)
    workdir = Path(options['workdir']) if options.get('workdir') else Path(tempfile.mkdtemp(prefix='cis-work-'))
    warnings = []

    def stage(name, msg=None, data=None):
        ctx.check()
        label, agent = STAGES[STAGE_INDEX[name]][1], STAGES[STAGE_INDEX[name]][2]
        ctx.progress(name)
        ctx.emit('stage', msg or label, stage=name, agent=agent, data=data)

    agent_state = {a['name']: 'not_selected' for a in AGENTS}
    for name in plan['agents']:
        agent_state[name] = 'waiting'

    def agent_run(name, status, message=None, findings=0, stage_name=None, data=None):
        agent_state[name] = status
        st = ctx.agent_stats[name]; st['status'] = status
        if findings:
            st['findings'] += findings
        ctx.emit('agent', message or f'{name}: {status}', stage=stage_name, agent=name, data={'status': status, 'findings': findings, **(data or {})})

    # 1. Recebimento
    stage('intake', 'Snapshot recebido em diretório temporário isolado; nenhum código será executado.', {'source_type': meta.get('source_type'), 'provider': meta.get('provider')})
    agent_run('Orchestrator', 'running', 'Orchestrator iniciou o planejamento.', stage_name='intake')

    # 2. Inventário
    stage('inventory')
    agent_run('Architecture Inspector', 'running', stage_name='inventory')
    stats = Counter(); manifests = []; skipped = []
    files = list(iter_files(root, stats, manifests, skipped))
    files_by_path = {f.path: f for f in files}
    languages = Counter(f.language for f in files)
    ctx.emit('inventory', f'{stats["discovered"]} arquivos descobertos, {stats["scanned"]} legíveis, {len(manifests)} manifestos.', stage='inventory', agent='Architecture Inspector',
             data={'discovered': stats['discovered'], 'scanned': stats['scanned'], 'languages': dict(languages)})

    # 3. Escopo
    stage('scope', f'Escopo: {meta.get("source", "snapshot local")} • ref {meta.get("ref") or "padrão"} • commit {meta.get("commit") or "não identificado"}.')
    snapshot_files = []
    if options.get('snapshot_dir'):
        snapshot_files, snap_bytes = _snapshot(files, Path(options['snapshot_dir']), config.SNAPSHOT_LIMIT)
        ctx.emit('info', f'Snapshot somente leitura retido para o explorador de código ({len(snapshot_files)} arquivos, {snap_bytes // 1024} KiB).', stage='scope', agent='Orchestrator')
        if len(snapshot_files) < len(files):
            warnings.append('Snapshot de código truncado pelo limite de armazenamento; parte dos arquivos não estará no explorador.')

    # 4. Planejamento
    tools_available = {n: ADAPTERS[n].detect()['available'] for n in plan['scanners']}
    stage('plan', f'Perfil {plan["name"]}: {len(plan["detection_agents"])} inspetores, {sum(tools_available.values())}/{len(plan["scanners"])} scanners disponíveis.',
          {'agents': plan['agents'], 'scanners': tools_available, 'osv': plan['osv'] and allow_network})

    # 5. Análise estática
    stage('static')
    routes = []
    flows = []
    t0 = time.monotonic()
    for a in plan['detection_agents']:
        if a != 'Dependency Inspector':
            agent_run(a, 'running', stage_name='static')
    static = scan_files(files, stats, set(plan['detection_agents']), routes, flows)
    per_agent = Counter(f['agent'] for f in static)
    for a in plan['detection_agents']:
        if a != 'Dependency Inspector':
            ctx.agent_stats[a]['duration'] += (time.monotonic() - t0) / max(len(plan['detection_agents']), 1)
            agent_run(a, 'completed', f'{a}: {per_agent.get(a, 0)} achado(s).', per_agent.get(a, 0), 'static')
    for f in static:
        ctx.emit('finding', f'[{f["severity"]}] {f["title"]} — {f["file"]}:{f["line"]}', stage='static', agent=f['agent'], data={'id': f['id'], 'severity': f['severity']})

    # 6. Scanners e dependências
    stage('scanners')
    # Só altera a árvore quando ela é uma cópia descartável criada pelo CIS.
    removed = neutralize_configs(root) if options.get('ephemeral_root') else []
    if not options.get('ephemeral_root') and plan['scanners']:
        warnings.append('Raiz não descartável: configurações de ferramentas do alvo não foram neutralizadas.')
    if removed:
        ctx.emit('info', f'{len(removed)} arquivo(s) de configuração de ferramentas do alvo neutralizado(s) antes da execução.', stage='scanners', agent='Orchestrator', data={'files': removed[:20]})
    tool_results = []
    external = []
    inv_for_tools = {'languages': dict(languages), 'manifests': manifests, 'iac': []}
    arch_pre = [f.path for f in files if architecture.IAC_NAMES.search(f.path)]
    inv_for_tools['iac'] = arch_pre
    for name in plan['scanners']:
        ctx.check()
        adapter = ADAPTERS[name]
        ctx.emit('tool', f'{name}: iniciando.', stage='scanners', agent=adapter.agent, data={'tool': name, 'status': 'running'})
        res = adapter.run(root, workdir / name, inv_for_tools, allow_network, timeout)
        tool_results.append(res.summary())
        external.extend(res.findings)
        ctx.emit('tool', f'{name}: {res.status} ({len(res.findings)} achados, {res.duration:.1f}s).' + (f' {res.errors[0][:200]}' if res.errors and res.status != 'completed' else ''),
                 stage='scanners', agent=adapter.agent, data=res.summary())
    deps = {'components': [], 'manifests': [], 'stats': {}, 'vulnerabilities': [], 'osv': 'not_run'}
    if 'Dependency Inspector' in plan['detection_agents']:
        agent_run('Dependency Inspector', 'running', stage_name='scanners')
        deps.update(dependencies.inventory(files))
        msg = f'Dependency Inspector: {deps["stats"].get("total", 0)} componentes ({deps["stats"].get("direct", 0)} diretos).'
        if plan['osv'] or options.get('osv'):
            if allow_network:
                try:
                    vulns, osv_findings, osv_warn = osv.query(deps['components'], emit=lambda m: ctx.emit('tool', m, stage='scanners', agent='Dependency Inspector'))
                    deps['vulnerabilities'] = vulns; deps['osv'] = 'completed'; external.extend(osv_findings); warnings.extend(osv_warn)
                    tool_results.append({'tool': 'osv-api', 'status': 'completed', 'version': 'v1', 'findings': len(osv_findings), 'errors': osv_warn[:5], 'duration': 0, 'command': 'POST api.osv.dev/v1/querybatch', 'coverage': {'queried': sum(c['pinned'] for c in deps['components'])}})
                except (osv.OSVError, ValueError) as exc:
                    deps['osv'] = 'failed'; warnings.append(f'Consulta OSV falhou: {exc}')
                    tool_results.append({'tool': 'osv-api', 'status': 'failed', 'version': 'v1', 'findings': 0, 'errors': [str(exc)], 'duration': 0, 'command': 'POST api.osv.dev', 'coverage': {}})
            else:
                deps['osv'] = 'skipped'
                tool_results.append({'tool': 'osv-api', 'status': 'skipped', 'version': 'v1', 'findings': 0, 'errors': ['Rede não autorizada para esta auditoria.'], 'duration': 0, 'command': '', 'coverage': {}})
        agent_run('Dependency Inspector', 'completed', msg, len([f for f in external if f.get('agent') == 'Dependency Inspector']), 'scanners')

    # 7. Contexto arquitetural
    stage('context')
    arch = architecture.analyze(files, routes)
    agent_run('Architecture Inspector', 'completed', f'Architecture Inspector: {len(arch["components"])} componentes, {len(arch["edges"])} relações, {len(arch["entry_points"])} pontos de entrada.', stage_name='context')

    # 8–9. Consolidação e deduplicação
    stage('consolidate', f'{len(static)} achados de regras CIS + {len(external)} de ferramentas externas.')
    combined = static + external
    stage('dedup')
    findings, merged = dedupe(combined)
    ctx.emit('info', f'{merged} duplicata(s) consolidada(s); {len(findings)} achados únicos.', stage='dedup', agent='Evidence Validator')

    # 10. Validação
    stage('validate')
    agent_run('Evidence Validator', 'running', stage_name='validate')
    findings = validate(findings, files_by_path, bool(options.get('retain_snippets', True)))
    verified = sum(f['validation']['evidence_verified'] for f in findings)
    agent_run('Evidence Validator', 'completed', f'Evidence Validator: {verified}/{len(findings)} evidências localizadas no snapshot.', stage_name='validate')

    # 11. Classificação
    stage('classify')
    findings = classify(findings)

    # Fluxos de dados confirmados ligados aos achados correspondentes.
    flow_at = {}
    for fl in flows:
        flow_at.setdefault((fl['file'], fl['sink_line']), fl)
    for f in findings:
        fl = flow_at.get((f['file'], f['line']))
        if fl:
            f['taint'] = {'source_kind': fl['source_kind'], 'source_line': fl['source_line'], 'sink': fl['sink'], 'variable': fl['variable']}
    threat_model = threat.analyze(findings, arch, flows, routes)

    # 12. Recomendações
    stage('recommend')
    agent_run('Remediation Advisor', 'running', stage_name='recommend')
    recs = recommendations(findings)
    agent_run('Remediation Advisor', 'completed', f'Remediation Advisor: {len(recs)} recomendações priorizadas.', stage_name='recommend')

    # 13. Relatório
    stage('report')
    counts = Counter(f['severity'] for f in findings)
    coverage = {**dict(stats), 'snapshot_files': len(snapshot_files), 'neutralized_configs': len(removed)}
    score = compute_score(findings, coverage)
    executed_tools = [t for t in tool_results if t['status'] == 'completed']
    not_executed = [t for t in tool_results if t['status'] != 'completed']
    if stats.get('finding_limit'):
        warnings.append('Limite de achados atingido; resultados truncados.')
    if stats.get('python_parse_failed') or stats.get('analysis_error'):
        warnings.append('Parte da análise sintática não pôde ser concluída.')
    warnings.append('Triagem estática; ausência de achados não comprova segurança.')
    gaps = ['DAST e testes ativos não executados (análise de ataque é apenas estática).', 'Histórico Git não analisado (somente snapshot).']
    if not executed_tools:
        gaps.append('Nenhum scanner externo executado; apenas regras determinísticas do CIS.')
    if deps.get('osv') != 'completed':
        gaps.append('Vulnerabilidades conhecidas (CVE) não consultadas nesta auditoria.')
    agents_out = []
    for a in AGENTS:
        st = ctx.agent_stats.get(a['name'], {})
        status = agent_state[a['name']]
        if status == 'running':
            status = 'completed'
        agents_out.append({'name': a['name'], 'status': status if status != 'waiting' else 'completed', 'scope': a['objective'], 'implementation': a['implementation'],
                           'findings': sum(1 for f in findings if f.get('agent') == a['name']), 'duration': round(st.get('duration', 0.0), 3)})
    agent_run('Report Generator', 'completed', 'Report Generator: relatório consolidado.', stage_name='report')
    agent_run('Orchestrator', 'completed', 'Orchestrator: auditoria consolidada.', stage_name='report')

    result = {
        'version': config.VERSION, 'generated': datetime.now(timezone.utc).isoformat(), 'profile': plan['profile'], 'profile_name': plan['name'],
        'meta': {k: v for k, v in meta.items() if k in {'source', 'source_type', 'provider', 'ref', 'commit', 'project'}},
        'findings': findings, 'counts': {s: counts[s] for s in SEVERITIES}, 'coverage': coverage, 'skipped_files': skipped[:300],
        'languages': dict(languages), 'manifests': manifests, 'inventory': arch['inventory'],
        'architecture': {k: arch[k] for k in ('components', 'edges', 'entry_points', 'trust_boundaries', 'modules', 'debt')},
        'dependencies': deps, 'tools': tool_results, 'agents': agents_out, 'recommendations': recs, 'score': score,
        'threat_model': threat_model, 'data_flows': flows[:300],
        'warnings': warnings, 'gaps': gaps, 'plan': {'agents': plan['agents'], 'scanners': plan['scanners'], 'allow_network': allow_network},
        'duration_seconds': round(time.monotonic() - started, 2),
    }
    shutil.rmtree(workdir, ignore_errors=True)
    return result
