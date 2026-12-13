"""Interface CLI para inspeção local e integração CI/CD (sem executar o código-alvo).

Códigos de saída: 0 = concluído (e gate aprovado, se solicitado); 1 = gate reprovado ou
achados HIGH/CRITICAL com --fail-on-high; 2 = erro de ingestão. O código 0 não é
certificação de segurança.
"""
import argparse
import json
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from .agents import PROFILES
from .engine import run_pipeline
from .gate import evaluate
from .reports import build, to_markdown, to_sarif
from .sources import SourceError, extract_zip, fetch_repository


def main(argv=None):
    parser = argparse.ArgumentParser(description='CIS — auditoria estática local (o código analisado nunca é executado)')
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--zip', type=Path, help='Arquivo ZIP do projeto')
    group.add_argument('--github', help='URL de repositório público (compatibilidade 0.1)')
    group.add_argument('--repo', help='URL de repositório GitHub, GitLab.com ou Bitbucket público')
    parser.add_argument('--ref', default='', help='Branch, tag ou commit (somente --repo/--github)')
    parser.add_argument('--authorized', action='store_true', required=True, help='Confirma autorização para analisar o código')
    parser.add_argument('--profile', default='standard', choices=sorted(PROFILES), help='Perfil de auditoria')
    parser.add_argument('--allow-network', action='store_true', help='Permite consultas OSV/SCA (somente nomes e versões de pacotes)')
    parser.add_argument('--output', type=Path, help='Relatório JSON completo')
    parser.add_argument('--sarif', type=Path, help='Exporta SARIF 2.1.0 (ex.: GitHub Code Scanning)')
    parser.add_argument('--markdown', type=Path, help='Exporta relatório técnico em Markdown')
    parser.add_argument('--fail-on-high', action='store_true', help='Retorna 1 se houver achados HIGH/CRITICAL (a revisar).')
    parser.add_argument('--gate', action='store_true', help='Aplica o Security Gate (padrão: 0 críticos, 0 altos, confiança mínima média)')
    parser.add_argument('--max-critical', type=int, default=0)
    parser.add_argument('--max-high', type=int, default=0)
    parser.add_argument('--max-medium', type=int, default=-1)
    args = parser.parse_args(argv)
    meta = {}
    try:
        with TemporaryDirectory(prefix='cis-cli-') as d:
            tmp = Path(d)
            archive = args.zip
            url = args.repo or args.github
            if url:
                archive = tmp / 'repo.zip'
                info = fetch_repository(url, archive, args.ref)
                meta = {'source': url, 'source_type': 'repo', 'provider': info['provider'], 'ref': args.ref, 'commit': info['commit']}
            else:
                meta = {'source': str(args.zip.name), 'source_type': 'zip'}
            root = extract_zip(archive, tmp / 'source')
            report = run_pipeline(root, {'profile': args.profile, 'allow_network': args.allow_network, 'ephemeral_root': True, 'workdir': str(tmp / 'work')}, meta=meta)
    except (SourceError, OSError) as exc:
        parser.exit(2, f'Erro: {exc}\n')
    audit = {'id': 'cli', 'source': meta.get('source', ''), 'source_type': meta.get('source_type'), 'ref': meta.get('ref'), 'commit_sha': meta.get('commit'),
             'profile': args.profile, 'created': report['generated'], 'finished': report['generated'], 'status': 'completed', 'result': report}
    text = json.dumps(report, ensure_ascii=False, indent=2)
    if args.output:
        args.output.write_text(text, encoding='utf-8')
    elif not (args.sarif or args.markdown):
        print(text)
    if args.sarif:
        args.sarif.write_text(json.dumps(to_sarif(audit), ensure_ascii=False, indent=2), encoding='utf-8')
    policy = {'max_critical': args.max_critical, 'max_high': args.max_high, 'max_medium': args.max_medium, 'min_confidence': 'MEDIUM'}
    if args.markdown:
        args.markdown.write_text(to_markdown(build(audit, 'technical', {'gate': policy})), encoding='utf-8')
    code = 0
    if args.gate:
        gate = evaluate(report['findings'], policy)
        print(f'Security Gate: {"APROVADO" if gate["passed"] else "REPROVADO"}' + ('' if gate['passed'] else ' — ' + '; '.join(gate['reasons'])), file=sys.stderr)
        code = 0 if gate['passed'] else 1
    if args.fail_on_high and (report['counts']['HIGH'] or report['counts']['CRITICAL']):
        code = 1
    return code


if __name__ == '__main__':
    raise SystemExit(main())
