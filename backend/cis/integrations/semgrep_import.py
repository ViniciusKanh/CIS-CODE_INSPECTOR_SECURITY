"""Importa resultado JSON de Semgrep para arquivo separado, sem confiar em mensagens do alvo."""
import argparse, json
from pathlib import Path, PurePosixPath
from cis.models import Finding


def normalize(report):
    items=[]
    for entry in report.get('results',[])[:2000]:
        extra=entry.get('extra',{}); path=str(entry.get('path',''))
        # Não persistir caminhos absolutos, mensagens, snippets nem metadados livres.
        if not path or path.startswith('/') or '\\' in path or ':' in path or '..' in PurePosixPath(path).parts: continue
        sev={'ERROR':'HIGH','WARNING':'MEDIUM','INFO':'LOW'}.get(extra.get('severity'),'INFO')
        line=entry.get('start',{}).get('line',0)
        if not isinstance(line,int) or line<1: continue
        rule=str(entry.get('check_id','unknown'))
        if len(rule)>160 or not all(c.isalnum() or c in '._-' for c in rule): rule='unknown'
        items.append(Finding('SEMGREP-'+rule,'Achado de scanner externo',sev,'Código',path,line,'Não verificado','Correspondência reportada pelo Semgrep; trecho omitido.','Revise a regra e o contexto do arquivo em ambiente autorizado.','MEDIUM','semgrep').to_dict())
    return {'scanner':'semgrep','findings':items,'warnings':['Importação auxiliar; resultado não agregado automaticamente à auditoria CIS.','Cobertura e erros do scanner devem ser conferidos no relatório original.']}


def main():
    p=argparse.ArgumentParser();p.add_argument('--input',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    if a.input.stat().st_size>25*1024*1024:p.error('JSON acima de 25 MiB')
    a.output.write_text(json.dumps(normalize(json.loads(a.input.read_text(encoding='utf-8'))),ensure_ascii=False,indent=2),encoding='utf-8')

if __name__=='__main__':main()
