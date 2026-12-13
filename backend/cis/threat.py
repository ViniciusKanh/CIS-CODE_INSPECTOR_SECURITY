"""Modelagem de ameaças e caminhos de ataque (determinístico, fundamentado em evidência).

Combina achados, arquitetura, pontos de entrada e fluxos de dados (taint) para produzir um
diagnóstico no ponto de vista do atacante — SEM executar nenhum ataque. Cada caminho de ataque
é uma hipótese rastreável: liga uma superfície de exposição (ex.: rota sem autenticação) a um
achado concreto e ao ativo afetado, com pré-condições e impacto. Serve para priorizar correções
e comunicar risco; não substitui teste dinâmico autorizado (DAST).
"""
from __future__ import annotations

from collections import defaultdict

from .models import severity_rank

# Mapeamento CWE/categoria → STRIDE (orientação, não classificação formal).
STRIDE = {
    'Spoofing': ['CWE-287', 'CWE-347', 'CWE-384', 'CWE-290', 'Autenticação'],
    'Tampering': ['CWE-89', 'CWE-78', 'CWE-94', 'CWE-95', 'CWE-502', 'CWE-22', 'CWE-1336', 'Banco de dados'],
    'Repudiation': ['CWE-778', 'CWE-532'],
    'Information Disclosure': ['CWE-200', 'CWE-209', 'CWE-532', 'CWE-798', 'CWE-295', 'CWE-918', 'Credenciais', 'Privacidade'],
    'Denial of Service': ['CWE-400', 'CWE-1333'],
    'Elevation of Privilege': ['CWE-862', 'CWE-863', 'CWE-250', 'CWE-269', 'Autorização'],
}
# Técnica (rótulo defensivo inspirado em kill chain) por tipo de achado.
STAGE = {
    'ssti': 'Execução remota', 'code-exec': 'Execução remota', 'os-command': 'Execução remota', 'deserialize': 'Execução remota',
    'sql': 'Acesso a dados', 'path': 'Acesso a dados', 'ssrf': 'Movimento lateral / acesso interno',
}
SINK_LABEL = {'os-command': 'injeção de comando', 'code-exec': 'execução dinâmica', 'sql': 'injeção SQL', 'ssti': 'injeção de template',
              'deserialize': 'desserialização insegura', 'path': 'path traversal', 'ssrf': 'SSRF'}
SENSITIVE_TYPES = {'database', 'cache', 'storage', 'ai', 'external', 'auth'}
EXPLOIT = {'CRITICAL': 'alta', 'HIGH': 'alta', 'MEDIUM': 'média', 'LOW': 'baixa', 'INFO': 'baixa'}


def _stride_of(finding):
    cwe = finding.get('cwe', '')
    cat = finding.get('category', '')
    for name, keys in STRIDE.items():
        if cwe in keys or cat in keys:
            return name
    return 'Tampering'


def _top_dir(path):
    parts = path.split('/')
    return parts[0] if len(parts) > 1 else '(raiz)'


def analyze(findings, architecture, flows, entry_points):
    """Retorna o modelo de ameaças: resumo, caminhos de ataque, STRIDE e exposição."""
    open_f = [f for f in findings if f.get('status') not in {'FALSE_POSITIVE', 'FIXED'}]
    by_file = defaultdict(list)
    for f in open_f:
        by_file[f['file']].append(f)
    flows_by_file = defaultdict(list)
    for fl in flows:
        flows_by_file[fl['file']].append(fl)

    components = architecture.get('components', [])
    comp_by_file = defaultdict(list)
    for c in components:
        for path in c.get('files', []):
            comp_by_file[path].append(c)
    sensitive = [c for c in components if c['type'] in SENSITIVE_TYPES]

    unauth = [r for r in entry_points if not r.get('auth_visible')]
    unauth_dirs = {_top_dir(r['file']) for r in unauth}

    paths = []
    # 1) Caminhos fortes: fluxo de dados (taint) confirmado = execução/injeção explorável.
    for fl in flows:
        sink_finding = next((f for f in by_file.get(fl['file'], []) if abs(f['line'] - fl['sink_line']) <= 1 and f.get('taint') is not None or
                             (f['line'] == fl['sink_line'])), None)
        # Rota de entrada: handler que contém o sink (maior linha <= sink no mesmo arquivo); senão, mesma pasta.
        same_file = [r for r in entry_points if r['file'] == fl['file'] and r['line'] <= fl['sink_line']]
        reachable_route = max(same_file, key=lambda r: r['line']) if same_file else \
            next((r for r in entry_points if _top_dir(r['file']) == _top_dir(fl['file'])), None)
        entry = ('rota ' + reachable_route['method'] + ' ' + reachable_route['path']) if reachable_route else 'entrada do usuário'
        unauth_entry = reachable_route is not None and not reachable_route.get('auth_visible')
        hit_components = sorted({c['label'] for c in comp_by_file.get(fl['file'], [])} | {c['label'] for c in sensitive if fl['sink'] in ('sql', 'path') and c['type'] in ('database', 'storage')})
        steps = [
            {'stage': 'Exposição', 'detail': f"{entry}" + (' (sem controle de acesso visível)' if unauth_entry else '')},
            {'stage': 'Entrada maliciosa', 'detail': f"{fl['source_kind']} (origem na linha {fl['source_line']}) não é sanitizada"},
            {'stage': STAGE.get(fl['sink'], 'Impacto'), 'detail': f"{SINK_LABEL.get(fl['sink'], fl['sink'])} em {fl['file']}:{fl['sink_line']}"},
        ]
        paths.append({
            'id': f"ap-{fl['file']}-{fl['sink_line']}".replace('/', '_'),
            'title': f"{SINK_LABEL.get(fl['sink'], fl['sink']).capitalize()} via {fl['source_kind']}",
            'severity': fl['severity'], 'confidence': 'HIGH', 'kind': 'fluxo-confirmado',
            'entry': entry, 'unauthenticated': unauth_entry, 'cwe': fl['cwe'], 'stride': _stride_of({'cwe': fl['cwe']}),
            'steps': steps, 'file': fl['file'], 'line': fl['sink_line'], 'source_line': fl['source_line'],
            'preconditions': ['Rota/entrada alcançável pelo atacante'] + ([] if unauth_entry else ['Credenciais válidas ou sessão ativa']) + ['Ausência de sanitização no caminho do dado'],
            'impact': {'os-command': 'Execução de comandos no servidor (comprometimento total possível).', 'code-exec': 'Execução de código arbitrário no servidor.',
                       'sql': 'Leitura/alteração não autorizada do banco de dados.', 'ssti': 'Execução remota via template.',
                       'deserialize': 'Execução remota de código via objeto malicioso.', 'path': 'Leitura/escrita de arquivos fora do escopo.',
                       'ssrf': 'Acesso a serviços internos e metadados de nuvem.'}.get(fl['sink'], 'Impacto dependente do contexto.'),
            'components': hit_components, 'finding_ids': [f['id'] for f in by_file.get(fl['file'], []) if f['line'] == fl['sink_line']],
            'exploitability': 'alta',
        })

    # 2) Caminhos por exposição: rota sem autenticação cujo arquivo concentra achados sérios.
    strong_rules = {'CIS-AUTHZ-001'}
    for r in unauth:
        serious = [f for f in by_file.get(r['file'], []) if severity_rank(f['severity']) <= 2]
        if not serious and r['method'] in ('GET',):
            continue
        if any(p.get('file') == r['file'] and p['kind'] == 'fluxo-confirmado' for p in paths):
            continue
        comps = sorted({c['label'] for c in comp_by_file.get(r['file'], [])})
        worst = min(serious, key=lambda f: severity_rank(f['severity'])) if serious else None
        paths.append({
            'id': f"ap-route-{r['file']}-{r['line']}".replace('/', '_'),
            'title': f"Acesso não autenticado: {r['method']} {r['path']}",
            'severity': worst['severity'] if worst else ('HIGH' if r['method'] != 'GET' else 'MEDIUM'), 'confidence': 'MEDIUM', 'kind': 'exposição',
            'entry': f"rota {r['method']} {r['path']}", 'unauthenticated': True, 'cwe': 'CWE-862', 'stride': 'Elevation of Privilege',
            'steps': [{'stage': 'Exposição', 'detail': f"{r['method']} {r['path']} sem controle de acesso visível ({r['file']}:{r['line']})"}]
                     + ([{'stage': 'Abuso', 'detail': f"{worst['title']} em {worst['file']}:{worst['line']}"}] if worst else
                        [{'stage': 'Abuso', 'detail': 'Operação que altera estado exposta sem autenticação'}]),
            'preconditions': ['Rota alcançável pela rede'],
            'impact': 'Execução de ação sensível sem autenticação (Broken Access Control).',
            'components': comps, 'finding_ids': [f['id'] for f in serious[:5]] + [f['id'] for f in by_file.get(r['file'], []) if f['rule'] in strong_rules],
            'exploitability': 'média',
        })

    # 3) Exposição de segredos como habilitador de outros ataques.
    secrets = [f for f in open_f if f.get('category') == 'Credenciais']
    if secrets:
        paths.append({
            'id': 'ap-secrets', 'title': 'Credenciais expostas habilitam acesso direto', 'severity': secrets[0]['severity'], 'confidence': 'MEDIUM',
            'kind': 'exposição', 'entry': 'código-fonte / artefato acessível', 'unauthenticated': True, 'cwe': 'CWE-798', 'stride': 'Information Disclosure',
            'steps': [{'stage': 'Exposição', 'detail': f'{len(secrets)} credencial(is) no código/configuração'},
                      {'stage': 'Acesso', 'detail': 'Uso direto da credencial contra o serviço correspondente'}],
            'preconditions': ['Acesso ao repositório, artefato ou histórico'],
            'impact': 'Acesso autenticado direto a serviços/dados protegidos pela credencial.',
            'components': sorted({c['label'] for s in secrets for c in comp_by_file.get(s['file'], [])}),
            'finding_ids': [f['id'] for f in secrets[:10]], 'exploitability': 'alta',
        })

    paths.sort(key=lambda p: (severity_rank(p['severity']), 0 if p['unauthenticated'] else 1, 0 if p['kind'] == 'fluxo-confirmado' else 1))

    stride_counts = defaultdict(int)
    for f in open_f:
        stride_counts[_stride_of(f)] += 1

    crit_paths = [p for p in paths if p['severity'] in ('CRITICAL', 'HIGH')]
    exposure = {
        'entry_points': len(entry_points), 'unauthenticated_entry_points': len(unauth),
        'confirmed_dataflows': len(flows), 'exposed_sinks': sorted({SINK_LABEL.get(fl['sink'], fl['sink']) for fl in flows}),
        'sensitive_components': sorted({c['label'] for c in sensitive}), 'secrets': len(secrets),
        'internet_exposed': 'internet' in architecture.get('trust_boundaries', []),
    }
    rating = 'crítico' if any(p['severity'] == 'CRITICAL' and p['unauthenticated'] for p in paths) else \
             'alto' if crit_paths else 'moderado' if paths else 'baixo (nos itens verificados)'
    return {
        'summary': {
            'risk_rating': rating, 'attack_paths': len(paths), 'critical_paths': len(crit_paths),
            'unauthenticated_paths': sum(1 for p in paths if p['unauthenticated']),
            'confirmed_exploitable': sum(1 for p in paths if p['kind'] == 'fluxo-confirmado'),
        },
        'exposure': exposure, 'attack_paths': paths[:60], 'stride': dict(stride_counts),
        'methodology': 'Caminhos derivados de evidência estática (achados + arquitetura + fluxo de dados). Hipóteses não exploradas ativamente.',
        'disclaimer': 'Diagnóstico ofensivo apenas analítico. Nenhum ataque foi executado. Teste dinâmico (DAST) requer ambiente e autorização explícitos.',
    }
