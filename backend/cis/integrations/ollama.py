"""Síntese opcional por LLM local. Envia apenas contagens e categorias permitidas."""
import argparse
import json
import urllib.request
from pathlib import Path
from collections import Counter
from cis.models import SEVERITIES

CATEGORIES = {'Credenciais', 'Configuração', 'Código', 'Infraestrutura', 'Banco de dados'}


def payload(report, model):
    result = report.get('result', report)
    counts = Counter(x['severity'] for x in result['findings'] if x.get('severity') in SEVERITIES)
    categories = Counter(x['category'] for x in result['findings'] if x.get('category') in CATEGORIES)
    # Nunca encaminhar conteúdo bruto, caminhos, nomes de repos ou credenciais.
    data = {'gravidades':dict(counts),'categorias':dict(categories)}
    return {'model':model,'stream':False,'messages':[
        {'role':'system','content':'Você é um assistente de triagem de segurança. Responda em português. Use apenas as contagens fornecidas. Não invente vulnerabilidades, não afirme que o software é seguro e indique necessidade de revisão humana. Gere prioridades defensivas em até 250 palavras.'},
        {'role':'user','content':json.dumps(data,ensure_ascii=False)}], 'options':{'num_predict':550,'temperature':0.2}}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        raise ValueError('Redirecionamento bloqueado.')


def summarize(report,model):
    req=urllib.request.Request('http://127.0.0.1:11434/api/chat',data=json.dumps(payload(report,model)).encode(),headers={'Content-Type':'application/json'})
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
    with opener.open(req,timeout=120) as response:
        raw=response.read(1024*1024+1)
        if len(raw)>1024*1024: raise ValueError('Resposta acima do limite.')
    return json.loads(raw)['message']['content']


def main():
    p=argparse.ArgumentParser(description='Síntese opcional por Ollama local; sem código-fonte.')
    p.add_argument('--report',type=Path,required=True);p.add_argument('--model',required=True)
    p.add_argument('--output',type=Path,required=True);args=p.parse_args()
    try:
        report=json.loads(args.report.read_text(encoding='utf-8'))
        text=summarize(report,args.model)
        args.output.write_text('# Síntese auxiliar de IA — não validada\n\n'+text+'\n',encoding='utf-8')
    except (OSError,ValueError,KeyError,TypeError) as exc:
        p.exit(2,f'Não foi possível gerar a síntese local: {type(exc).__name__}.\n')

if __name__=='__main__':main()
