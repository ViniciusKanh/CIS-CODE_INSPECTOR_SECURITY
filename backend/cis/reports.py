"""Report Generator: relatórios e exportações padronizadas.

Formatos: JSON, Markdown, HTML (autocontido e imprimível em PDF pelo navegador),
CSV, SARIF 2.1.0 e SBOM CycloneDX 1.5. Valores sensíveis já chegam mascarados.
"""
import csv
import html
import io
import json
from datetime import datetime, timezone

from . import config
from .dependencies import cyclonedx
from .gate import evaluate
from .models import SEVERITIES, STATE_LABELS, OPEN_STATES

KINDS = {
    'executive': 'Relatório executivo', 'technical': 'Relatório técnico', 'full': 'Auditoria completa', 'critical': 'Vulnerabilidades críticas e altas',
    'dependencies': 'Dependências e cadeia de suprimentos', 'architecture': 'Arquitetura e superfície de ataque', 'remediation': 'Plano de correção',
    'comparison': 'Comparação entre versões', 'predeploy': 'Avaliação pré-deploy', 'threat': 'Modelagem de ameaças e caminhos de ataque',
}
FORMATS = {'json': 'application/json', 'md': 'text/markdown; charset=utf-8', 'html': 'text/html; charset=utf-8', 'csv': 'text/csv; charset=utf-8',
           'sarif': 'application/sarif+json', 'sbom': 'application/vnd.cyclonedx+json'}


def compare(base, head):
    """Compara duas auditorias por impressão digital estável dos achados."""
    bf = {f.get('fingerprint') or f['id']: f for f in base['result']['findings']}
    hf = {f.get('fingerprint') or f['id']: f for f in head['result']['findings']}
    new = [hf[k] for k in hf.keys() - bf.keys()]
    fixed = [bf[k] for k in bf.keys() - hf.keys()]
    persistent = [hf[k] for k in hf.keys() & bf.keys()]
    key = lambda f: (SEVERITIES.index(f['severity']) if f['severity'] in SEVERITIES else 9, f['file'], f['line'])
    bs, hs = base['result']['score'], head['result']['score']
    return {'base': {'id': base['id'], 'created': base['created'], 'commit': base.get('commit_sha'), 'ref': base.get('ref'), 'score': bs['value'], 'counts': base['result']['counts'],
                     'coverage': base['result']['coverage'].get('scanned')},
            'head': {'id': head['id'], 'created': head['created'], 'commit': head.get('commit_sha'), 'ref': head.get('ref'), 'score': hs['value'], 'counts': head['result']['counts'],
                     'coverage': head['result']['coverage'].get('scanned')},
            'new': sorted(new, key=key), 'fixed': sorted(fixed, key=key), 'persistent': sorted(persistent, key=key),
            'score_delta': hs['value'] - bs['value'],
            'note': 'Correspondência por regra + arquivo + conteúdo normalizado da linha. Achados que mudaram de arquivo aparecem como novo + corrigido.'}


def _select(audit, kind):
    f = audit['result']['findings']
    if kind == 'threat':
        tm = audit['result'].get('threat_model') or {}
        ids = {fid for p in tm.get('attack_paths', []) for fid in p.get('finding_ids', [])}
        return [x for x in f if x['id'] in ids]
    if kind == 'critical':
        return [x for x in f if x['severity'] in ('CRITICAL', 'HIGH')]
    if kind == 'dependencies':
        return [x for x in f if x.get('category') == 'Dependências']
    if kind == 'executive':
        return [x for x in f if x['severity'] in ('CRITICAL', 'HIGH') and x.get('status') in OPEN_STATES][:10]
    if kind == 'architecture':
        return [x for x in f if x.get('agent') in {'Architecture Inspector', 'Authorization Inspector', 'API Security Inspector', 'Infrastructure Inspector'}]
    return f


def build(audit, kind='technical', settings=None, comparison=None):
    res = audit['result']
    gate = evaluate(res['findings'], (settings or {}).get('gate', {'max_critical': 0, 'max_high': 0, 'max_medium': -1, 'min_confidence': 'MEDIUM'}))
    return {
        'report': KINDS.get(kind, kind), 'kind': kind, 'generated': datetime.now(timezone.utc).isoformat(), 'generator': f'CIS {config.VERSION}',
        'workspace': audit.get('workspace', 'real'),
        'audit': {k: audit.get(k) for k in ('id', 'source', 'source_type', 'ref', 'commit_sha', 'profile', 'created', 'finished', 'status')},
        'score': res['score'], 'counts': res['counts'], 'coverage': res['coverage'], 'gaps': res.get('gaps', []), 'warnings': res.get('warnings', []),
        'tools': res.get('tools', []), 'agents': res.get('agents', []), 'gate': gate, 'recommendations': res.get('recommendations', []),
        'findings': _select(audit, kind), 'dependencies': res.get('dependencies') if kind in ('dependencies', 'full', 'technical') else None,
        'architecture': res.get('architecture') if kind in ('architecture', 'full') else None, 'comparison': comparison,
        'threat': res.get('threat_model') if kind in ('threat', 'full', 'executive', 'predeploy') else None,
        'disclaimer': 'Este relatório reflete a cobertura efetiva desta análise estática. Não constitui certificação de segurança; ausência de achados não comprova segurança.',
    }


def to_markdown(r):
    a = r['audit']; c = r['counts']
    out = [f'# {r["report"]} — CIS', '', f'> {r["disclaimer"]}', '']
    if r['workspace'] == 'demo':
        out += ['> **MODO DEMONSTRAÇÃO — dados sintéticos.**', '']
    out += ['## Escopo', '', '| Campo | Valor |', '|---|---|', f'| Auditoria | `{a["id"]}` |', f'| Origem | {a["source"]} |', f'| Ref / commit | {a.get("ref") or "padrão"} / {a.get("commit_sha") or "não identificado"} |',
            f'| Perfil | {a.get("profile")} |', f'| Gerado em | {r["generated"]} |', '',
            '## Resumo', '', f'Indicador heurístico: **{r["score"]["value"]}/100 ({r["score"]["grade"]})** — {r["score"]["disclaimer"]}', '',
            '| Critical | High | Medium | Low | Informational |', '|---|---|---|---|---|', f'| {c["CRITICAL"]} | {c["HIGH"]} | {c["MEDIUM"]} | {c["LOW"]} | {c["INFO"]} |', '',
            f'Security Gate: **{"aprovado" if r["gate"]["passed"] else "reprovado"}**' + ('' if r['gate']['passed'] else ' — ' + '; '.join(r['gate']['reasons'])), '']
    cov = r['coverage']
    out += ['## Cobertura', '', f'- Arquivos descobertos: {cov.get("discovered", 0)}; inspecionados: {cov.get("scanned", 0)}; excluídos: {cov.get("excluded", 0)}; não suportados: {cov.get("unsupported", 0)}; acima do limite: {cov.get("oversized", 0)}; ilegíveis: {cov.get("unreadable", 0)}.',
            '- Ferramentas: ' + ', '.join(f'{t["tool"]} ({t["status"]})' for t in r['tools']) if r['tools'] else '- Ferramentas externas: nenhuma selecionada.', '']
    out += ['### Lacunas e limitações', ''] + [f'- {g}' for g in r['gaps'] + r['warnings']] + ['']
    if r['comparison']:
        cmp = r['comparison']
        out += ['## Comparação', '', f'Base `{cmp["base"]["id"][:8]}` ({cmp["base"]["score"]}) → atual `{cmp["head"]["id"][:8]}` ({cmp["head"]["score"]}); variação {cmp["score_delta"]:+d}.', '',
                f'- Novos: {len(cmp["new"])}', f'- Corrigidos: {len(cmp["fixed"])}', f'- Persistentes: {len(cmp["persistent"])}', '']
    if r['recommendations'] and r['kind'] in ('executive', 'remediation', 'full', 'technical', 'predeploy'):
        out += ['## Recomendações prioritárias', '']
        for i, rec in enumerate(r['recommendations'], 1):
            out.append(f'{i}. **[{rec["priority"]}] {rec["title"]}** ({rec["rule"]}, {rec["occurrences"]}×) — {rec["remediation"]}' + (' _Patch assistido disponível._' if rec['patch_available'] else ''))
        out.append('')
    if r['kind'] != 'executive' or r['findings']:
        out += ['## Achados', '']
        for f in r['findings']:
            out += [f'### [{f["severity"]}] {f["title"]}', '', f'- ID: `{f["id"]}` · Regra: `{f["rule"]}` · {f.get("cwe") or "—"}' + (f' · {f["cve"]}' if f.get('cve') else ''),
                    f'- Local: `{f["file"]}:{f["line"]}` · Confiança: {f["confidence"]} · Estado: {STATE_LABELS.get(f.get("status"), f.get("status"))}',
                    f'- Fonte: {", ".join(f.get("sources") or [f.get("scanner", "")])} · Agente: {f.get("agent")}', f'- Evidência: {f.get("evidence")}']
            if r['kind'] != 'executive':
                out += [f'- Impacto: {f.get("impact") or "—"}', f'- Condições: {f.get("conditions") or "—"}', f'- Correção: {f.get("remediation")}', f'- Testes de validação: {f.get("tests") or "—"}']
            out.append('')
    if r.get('dependencies') and r['dependencies'].get('components'):
        d = r['dependencies']
        out += ['## Dependências', '', f'{d["stats"].get("total", 0)} componentes; consulta de vulnerabilidades: {d.get("osv")}.', '', '| Pacote | Versão | Ecossistema | Direta | Manifesto |', '|---|---|---|---|---|']
        out += [f'| {x["name"]} | {x["version"] or "—"} | {x["ecosystem"]} | {"sim" if x["direct"] else "não"} | {x["manifest"]} |' for x in d['components'][:500]]
        out.append('')
    if r.get('threat'):
        tm = r['threat']; sm = tm.get('summary', {})
        out += ['## Caminhos de ataque (análise estática)', '', f"> {tm.get('disclaimer', '')}", '',
                f"Exposição: **{sm.get('risk_rating', '—')}** · {sm.get('attack_paths', 0)} caminho(s), {sm.get('confirmed_exploitable', 0)} com fluxo confirmado, {sm.get('unauthenticated_paths', 0)} sem autenticação.", '']
        exp = tm.get('exposure', {})
        out += [f"Pontos de entrada: {exp.get('entry_points', 0)} ({exp.get('unauthenticated_entry_points', 0)} sem autenticação) · fluxos de dados confirmados: {exp.get('confirmed_dataflows', 0)} · segredos: {exp.get('secrets', 0)}.", '']
        for i, p in enumerate(tm.get('attack_paths', [])[:25], 1):
            out += [f"### {i}. [{p['severity']}] {p['title']}" + (' — sem autenticação' if p.get('unauthenticated') else ''), '',
                    f"- Entrada: {p['entry']} · STRIDE: {p.get('stride')} · explorabilidade: {p.get('exploitability')}",
                    f"- Impacto: {p.get('impact')}", '- Encadeamento:']
            out += [f"  {j}. {st['stage']}: {st['detail']}" for j, st in enumerate(p['steps'], 1)]
            if p.get('preconditions'):
                out.append('- Pré-condições: ' + '; '.join(p['preconditions']))
            if p.get('components'):
                out.append('- Componentes afetados: ' + ', '.join(p['components']))
            out.append('')
    if r.get('architecture'):
        ar = r['architecture']
        out += ['## Arquitetura', '', '| Componente | Tipo | Fronteira | Evidência |', '|---|---|---|---|']
        out += [f'| {c["label"]} | {c["kind"]} | {c["boundary"]} | {", ".join(e["file"] + ":" + str(e["line"]) for e in c["evidence"][:2]) or "inferido"} |' for c in ar['components']]
        out += ['', f'Pontos de entrada: {len(ar["entry_points"])}; relações comprovadas: {sum(e["relation"] == "proven" for e in ar["edges"])}; inferidas: {sum(e["relation"] == "inferred" for e in ar["edges"])}.', '']
    return '\n'.join(out) + '\n'


def to_html(r):
    md = to_markdown(r)
    body = []
    in_table = False
    for line in md.splitlines():
        esc = html.escape(line)
        if line.startswith('|'):
            cells = [c.strip() for c in line.strip('|').split('|')]
            if all(set(c) <= {'-'} for c in cells):
                continue
            if not in_table:
                body.append('<table>'); in_table = True
                body.append('<tr>' + ''.join(f'<th>{html.escape(c)}</th>' for c in cells) + '</tr>'); continue
            body.append('<tr>' + ''.join(f'<td>{html.escape(c)}</td>' for c in cells) + '</tr>'); continue
        if in_table:
            body.append('</table>'); in_table = False
        if line.startswith('### '):
            body.append(f'<h3>{html.escape(line[4:])}</h3>')
        elif line.startswith('## '):
            body.append(f'<h2>{html.escape(line[3:])}</h2>')
        elif line.startswith('# '):
            body.append(f'<h1>{html.escape(line[2:])}</h1>')
        elif line.startswith('> '):
            body.append(f'<p class="note">{html.escape(line[2:])}</p>')
        elif line.startswith('- ') or line[:3].rstrip('.').isdigit():
            body.append(f'<p class="li">{esc}</p>')
        elif line.strip():
            body.append(f'<p>{esc}</p>')
    if in_table:
        body.append('</table>')
    content = '\n'.join(body).replace('**', '')
    css = ('body{font:14px/1.55 Inter,Segoe UI,Arial,sans-serif;color:#0f172a;max-width:980px;margin:32px auto;padding:0 24px}h1{border-bottom:3px solid #00a374;padding-bottom:8px}'
           'h2{margin-top:28px;color:#0b3b56}h3{margin-bottom:4px}table{border-collapse:collapse;width:100%;margin:8px 0}td,th{border:1px solid #cbd5e1;padding:5px 8px;text-align:left;font-size:12px}'
           'th{background:#f1f5f9}.note{background:#fef9c3;border-left:4px solid #eab308;padding:8px 12px}.li{margin:2px 0 2px 12px}@media print{body{margin:0}h2{page-break-after:avoid}}')
    return (f'<!doctype html><html lang="pt-BR"><head><meta charset="utf-8"><title>{html.escape(r["report"])} — CIS</title>'
            f'<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'"><style>{css}</style></head><body>{content}'
            f'<p class="note">Para PDF: use Imprimir → Salvar como PDF no navegador.</p></body></html>')


def to_csv(r):
    buf = io.StringIO()
    w = csv.writer(buf)
    cols = ['id', 'severity', 'confidence', 'status', 'priority', 'rule', 'title', 'category', 'cwe', 'cve', 'file', 'line', 'scanner', 'agent', 'evidence', 'remediation']
    w.writerow(cols)
    for f in r['findings']:
        # Neutraliza injeção de fórmulas em planilhas (CSV injection).
        w.writerow([('\'' + str(f.get(c, ''))) if str(f.get(c, '')).startswith(('=', '+', '-', '@', '\t', '\r')) else f.get(c, '') for c in cols])
    return buf.getvalue()


def to_sarif(audit):
    res = audit['result']
    rules, results = {}, []
    level = {'CRITICAL': 'error', 'HIGH': 'error', 'MEDIUM': 'warning', 'LOW': 'note', 'INFO': 'note'}
    for f in res['findings']:
        rules.setdefault(f['rule'], {'id': f['rule'], 'name': f['rule'], 'shortDescription': {'text': f['title'][:200]},
                                     'fullDescription': {'text': (f.get('description') or f['title'])[:1000]}, 'help': {'text': f.get('remediation', '')[:1000]},
                                     'properties': {'tags': [t for t in [f.get('cwe'), f.get('category')] if t], 'security-severity': {'CRITICAL': '9.5', 'HIGH': '8.0', 'MEDIUM': '5.5', 'LOW': '3.0', 'INFO': '0.0'}[f['severity']]}})
        results.append({'ruleId': f['rule'], 'level': level[f['severity']], 'message': {'text': f'{f["title"]}. {f.get("evidence", "")}'[:1000]},
                        'locations': [{'physicalLocation': {'artifactLocation': {'uri': f['file']}, 'region': {'startLine': max(1, int(f['line'])), 'endLine': max(1, int(f.get('end_line') or f['line']))}}}],
                        'partialFingerprints': {'cisFingerprint/v1': f.get('fingerprint') or f['id']},
                        'properties': {'confidence': f.get('confidence'), 'status': f.get('status'), 'scanner': f.get('scanner'), 'cve': f.get('cve') or None}})
    return {'$schema': 'https://json.schemastore.org/sarif-2.1.0.json', 'version': '2.1.0',
            'runs': [{'tool': {'driver': {'name': 'CIS — Code Inspector Security', 'version': config.VERSION, 'informationUri': 'https://github.com/', 'rules': list(rules.values())}},
                      'versionControlProvenance': [{'repositoryUri': audit['source'], 'revisionId': audit.get('commit_sha')}] if audit.get('commit_sha') and str(audit['source']).startswith('https://') else [],
                      'results': results, 'properties': {'coverage': res['coverage'], 'gaps': res.get('gaps', [])}}]}


def export(audit, kind, fmt, settings=None, comparison=None):
    """Retorna (conteúdo str, media type, nome de arquivo)."""
    name = f'cis-{audit["id"][:12]}-{kind}'
    if fmt == 'sarif':
        return json.dumps(to_sarif(audit), ensure_ascii=False, indent=2), FORMATS['sarif'], f'cis-{audit["id"][:12]}.sarif'
    if fmt == 'sbom':
        meta = {'timestamp': datetime.now(timezone.utc).isoformat(), 'version': config.VERSION, 'name': audit['source'][:200], 'commit': audit.get('commit_sha')}
        return json.dumps(cyclonedx(audit['result'].get('dependencies') or {}, meta), ensure_ascii=False, indent=2), FORMATS['sbom'], f'cis-{audit["id"][:12]}.cdx.json'
    r = build(audit, kind, settings, comparison)
    if fmt == 'json':
        return json.dumps(r, ensure_ascii=False, indent=2), FORMATS['json'], name + '.json'
    if fmt == 'md':
        return to_markdown(r), FORMATS['md'], name + '.md'
    if fmt == 'html':
        return to_html(r), FORMATS['html'], name + '.html'
    if fmt == 'csv':
        return to_csv(r), FORMATS['csv'], name + '.csv'
    raise ValueError('Formato não suportado.')
