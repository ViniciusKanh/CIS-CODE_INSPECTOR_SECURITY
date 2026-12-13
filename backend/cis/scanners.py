"""Motor de regras determinísticas do CIS (scanner ``cis-static``).

Nenhuma regra importa, executa ou instala o código analisado: a análise é feita
sobre texto (expressões regulares por linha) e sobre a AST Python (``ast.parse``).
Cada regra pertence a um agente especializado, possui CWE, remediação e testes
sugeridos. Valores de credenciais nunca são incluídos nos achados.
"""
import ast
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from .config import MAX_FILE, MAX_FINDINGS
from .masking import TOKEN_PATTERNS
from . import taint as _taint
from .models import Finding

SKIP = {'.git', 'node_modules', '.venv', 'venv', '__pycache__', 'dist', 'build', 'vendor', '.next', '.tox', '.mypy_cache', 'coverage', 'target', '.idea', '.vscode'}
EXT = {'.py', '.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.vue', '.svelte', '.java', '.kt', '.go', '.rb', '.php', '.cs', '.rs', '.sql', '.json', '.yaml', '.yml', '.toml', '.ini', '.cfg', '.conf',
       '.sh', '.bash', '.ps1', '.html', '.htm', '.xml', '.properties', '.tf', '.hcl', '.txt', '.md', '.env', '.dockerfile', '.gradle', '.lock'}
MANIFESTS = {'package.json', 'package-lock.json', 'pnpm-lock.yaml', 'yarn.lock', 'requirements.txt', 'requirements-dev.txt', 'pyproject.toml', 'poetry.lock', 'uv.lock', 'Pipfile', 'Pipfile.lock',
             'pom.xml', 'build.gradle', 'go.mod', 'go.sum', 'Cargo.toml', 'Cargo.lock', 'composer.json', 'composer.lock', 'Gemfile', 'Gemfile.lock', 'Dockerfile', 'compose.yaml', 'compose.yml',
             'docker-compose.yml', 'docker-compose.yaml'}
LANGUAGES = {
    '.py': 'Python', '.js': 'JavaScript', '.mjs': 'JavaScript', '.cjs': 'JavaScript', '.jsx': 'JavaScript', '.ts': 'TypeScript', '.tsx': 'TypeScript',
    '.vue': 'Vue', '.svelte': 'Svelte', '.java': 'Java', '.kt': 'Kotlin', '.go': 'Go', '.rb': 'Ruby', '.php': 'PHP', '.cs': 'C#', '.rs': 'Rust',
    '.sql': 'SQL', '.sh': 'Shell', '.bash': 'Shell', '.ps1': 'PowerShell', '.html': 'HTML', '.htm': 'HTML', '.tf': 'Terraform', '.hcl': 'HCL',
    '.json': 'JSON', '.yaml': 'YAML', '.yml': 'YAML', '.toml': 'TOML', '.xml': 'XML', '.md': 'Markdown',
}
JS = {'.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.vue', '.svelte'}
PY = {'.py'}
CODE = JS | PY | {'.java', '.kt', '.go', '.rb', '.php', '.cs', '.rs'}
CONFIG_EXT = {'.yaml', '.yml', '.json', '.toml', '.ini', '.cfg', '.conf', '.properties', '.env', '.tf', '.hcl'}

SECRET = re.compile(r'''(?i)\b(?:api[_-]?key|secret[_-]?key|client[_-]?secret|access[_-]?token|auth[_-]?token|password|passwd|database[_-]?url|private[_-]?key)\b\s*['"]?\s*[:=]\s*['"]([^'"\r\n]{8,})['"]''')
ENV_SECRET = re.compile(r'(?i)^\s*(?:export\s+)?(?:[A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|API_KEY|PRIVATE_KEY|DATABASE_URL)[A-Z0-9_]*)\s*=\s*(\S.*)$')
PLACEHOLDER = re.compile(r'(?i)^(?:your[-_ ]|example|dummy|changeme|change[-_]me|replace|placeholder|test[-_ ]|xxx|<|\$\{|\$\(|\{\{|%\(|\*+|none$|null$|os\.environ|process\.env|settings\.)')
TEST_PATH = re.compile(r'(?i)(^|/)(tests?|__tests__|spec|fixtures?|examples?|samples?|mocks?|docs?)(/|$)|(_test|\.test|\.spec)\.')
REFS = {
    'CWE-798': 'https://cwe.mitre.org/data/definitions/798.html', 'CWE-89': 'https://cwe.mitre.org/data/definitions/89.html',
    'CWE-78': 'https://cwe.mitre.org/data/definitions/78.html', 'CWE-79': 'https://cwe.mitre.org/data/definitions/79.html',
    'CWE-95': 'https://cwe.mitre.org/data/definitions/95.html', 'CWE-502': 'https://cwe.mitre.org/data/definitions/502.html',
    'CWE-295': 'https://cwe.mitre.org/data/definitions/295.html', 'CWE-862': 'https://cwe.mitre.org/data/definitions/862.html',
}


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str
    category: str
    cwe: str
    agent: str
    pattern: object
    exts: frozenset = frozenset()
    names: frozenset = frozenset()
    confidence: str = 'MEDIUM'
    evidence: str = ''
    remediation: str = ''
    description: str = ''
    impact: str = ''
    conditions: str = ''
    tests: str = ''
    owasp: str = ''


def R(id, title, sev, cat, cwe, agent, pattern, exts=(), names=(), **kw):
    return Rule(id, title, sev, cat, cwe, agent, re.compile(pattern), frozenset(exts), frozenset(names), **kw)


AG = {'code': 'Static Code Inspector', 'auth': 'Authentication Inspector', 'authz': 'Authorization Inspector', 'api': 'API Security Inspector',
      'db': 'Database Inspector', 'secrets': 'Secrets Inspector', 'infra': 'Infrastructure Inspector', 'privacy': 'Privacy Inspector',
      'ai': 'AI Security Inspector', 'quality': 'Quality Inspector', 'deps': 'Dependency Inspector', 'arch': 'Architecture Inspector'}

LINE_RULES = [
    R('CIS-TLS-001', 'Verificação TLS possivelmente desativada', 'HIGH', 'Configuração', 'CWE-295', AG['api'],
      r'\b(?:verify\s*=\s*False|rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*[\'"]?0|InsecureSkipVerify\s*:\s*true|CERT_NONE\b)', CODE | CONFIG_EXT,
      evidence='Padrão de configuração TLS insegura.', remediation='Ative a validação de certificado e configure a CA confiável.',
      description='A validação do certificado do servidor é desativada, permitindo interceptação (MITM).', impact='Interceptação e adulteração de tráfego, roubo de credenciais.',
      conditions='Atacante em posição de rede entre o cliente e o servidor.', tests='Teste que conecta a servidor com certificado autoassinado e espera falha de verificação.', owasp='A02:2021'),
    R('CIS-XSS-001', 'Renderização HTML que exige revisão', 'MEDIUM', 'Código', 'CWE-79', AG['code'], r'\b(?:dangerouslySetInnerHTML|innerHTML\s*=|outerHTML\s*=|insertAdjacentHTML\s*\()', JS,
      confidence='LOW', evidence='API de inserção direta de HTML detectada.', remediation='Confirme a origem dos dados; prefira renderização escapada (textContent) e sanitização (DOMPurify).',
      description='Inserção de HTML sem escape pode executar scripts quando o conteúdo é controlado pelo usuário.', impact='Execução de JavaScript no navegador da vítima (XSS).',
      conditions='Dados controlados por usuário chegam ao trecho sem sanitização.', tests='Teste com payload <img src=x onerror=alert(1)> verificando renderização escapada.', owasp='A03:2021'),
    R('CIS-XSS-002', 'Uso de document.write', 'MEDIUM', 'Código', 'CWE-79', AG['code'], r'\bdocument\.write(?:ln)?\s*\(', JS, confidence='LOW',
      evidence='Chamada document.write detectada.', remediation='Substitua por manipulação segura do DOM com textContent.', impact='Possível XSS.', owasp='A03:2021'),
    R('CIS-JS-001', 'Execução dinâmica de código JavaScript', 'HIGH', 'Código', 'CWE-95', AG['code'], r'(?<![\w.])(?:eval\s*\(|new\s+Function\s*\(|setTimeout\s*\(\s*[\'"`]|setInterval\s*\(\s*[\'"`])', JS,
      evidence='eval/new Function/timer com string detectado.', remediation='Elimine a avaliação de strings; use funções e parsing explícito (JSON.parse).',
      impact='Execução arbitrária de código se a entrada for controlada.', conditions='Entrada externa alcança o argumento avaliado.', owasp='A03:2021'),
    R('CIS-JS-002', 'Execução de comando com interpolação', 'HIGH', 'Código', 'CWE-78', AG['code'], r'\b(?:exec|execSync|spawn|spawnSync)\s*\(\s*(?:`[^`]*\$\{|[^,)]*\+\s*\w)', JS,
      evidence='Comando de sistema construído dinamicamente.', remediation='Use execFile/spawn com lista de argumentos e validação estrita (allowlist).',
      impact='Injeção de comandos no servidor.', conditions='Entrada externa compõe o comando.', owasp='A03:2021'),
    R('CIS-DB-001', 'Consulta SQL com interpolação de template', 'HIGH', 'Banco de dados', 'CWE-89', AG['db'], r'\b(?:query|execute|raw|\$queryRawUnsafe|\$executeRawUnsafe)\s*\(\s*`[^`]*\$\{', JS,
      evidence='Template literal com interpolação passado a API de consulta.', remediation='Use consultas parametrizadas ($1, ?) ou o query builder do ORM.',
      impact='Leitura/alteração indevida de dados (SQL Injection).', conditions='Valor interpolado controlado pelo usuário.', tests='Teste com entrada "\' OR 1=1 --" esperando tratamento literal.', owasp='A03:2021'),
    R('CIS-DB-002', 'Operador $where do MongoDB', 'MEDIUM', 'Banco de dados', 'CWE-943', AG['db'], r'[\'"]?\$where[\'"]?\s*:', JS | PY, confidence='LOW',
      evidence='Uso de $where (execução de JavaScript no banco).', remediation='Substitua por operadores de consulta declarativos.', impact='Injeção NoSQL.', owasp='A03:2021'),
    R('CIS-CRY-001', 'Algoritmo de hash fraco', 'LOW', 'Criptografia', 'CWE-327', AG['code'], r'\b(?:hashlib\.(?:md5|sha1)\s*\(|createHash\s*\(\s*[\'"](?:md5|sha1)[\'"]|MessageDigest\.getInstance\s*\(\s*"(?:MD5|SHA-?1)")', CODE,
      confidence='LOW', evidence='MD5/SHA-1 em uso.', remediation='Para integridade use SHA-256+; para senhas use Argon2id/bcrypt/scrypt.', impact='Colisões e quebra de integridade, se usado em contexto de segurança.', owasp='A02:2021'),
    R('CIS-AUTH-003', 'Senha protegida com hash inadequado', 'HIGH', 'Autenticação', 'CWE-916', AG['auth'], r'(?i)(?:md5|sha1|sha256)\s*\(.*(?:password|senha|passwd)|(?:password|senha|passwd).*(?:md5|sha1|sha256)\s*\(', CODE,
      evidence='Hash rápido aplicado a senha.', remediation='Use Argon2id, bcrypt ou scrypt com salt e custo adequado.', impact='Quebra offline de senhas após vazamento da base.',
      tests='Teste que verifica o prefixo do hash armazenado ($argon2id$ ou $2b$).', owasp='A02:2021'),
    R('CIS-CRY-002', 'Gerador aleatório não criptográfico para segredo', 'MEDIUM', 'Criptografia', 'CWE-338', AG['auth'], r'(?i)(?:Math\.random\(\)|random\.(?:random|randint|choice)\().*(?:token|secret|password|senha|otp|nonce|salt|key)|(?:token|secret|password|senha|otp|nonce|salt)\w*\s*=.*(?:Math\.random\(\)|random\.(?:random|randint|choice)\()', CODE,
      evidence='PRNG previsível em valor sensível.', remediation='Use secrets (Python) ou crypto.randomBytes/crypto.getRandomValues (JS).', impact='Tokens previsíveis.', owasp='A02:2021'),
    R('CIS-AUTH-001', 'Verificação de assinatura JWT desativada', 'HIGH', 'Autenticação', 'CWE-347', AG['auth'], r'''(?i)(?:verify_signature['"]?\s*:\s*False|verify\s*=\s*False.*jwt|jwt.*verify\s*=\s*False|algorithms?\s*[=:]\s*\[?\s*['"]none['"])''', CODE,
      evidence='Decodificação JWT sem validação de assinatura ou algoritmo none.', remediation='Valide assinatura, algoritmo esperado (allowlist), exp, aud e iss.',
      impact='Forja de tokens e bypass de autenticação.', conditions='Token controlado pelo cliente.', tests='Teste com token assinado por outra chave esperando 401.', owasp='A07:2021'),
    R('CIS-AUTH-002', 'Cookie de sessão sem atributo de segurança', 'MEDIUM', 'Autenticação', 'CWE-614', AG['auth'], r'''(?i)(?:SESSION_COOKIE_SECURE\s*=\s*False|SESSION_COOKIE_HTTPONLY\s*=\s*False|httpOnly\s*:\s*false|secure\s*:\s*false|samesite\s*[=:]\s*['"]?none)''', CODE | CONFIG_EXT,
      confidence='LOW', evidence='Configuração de cookie sem Secure/HttpOnly/SameSite.', remediation='Defina Secure, HttpOnly e SameSite=Lax/Strict para cookies de sessão.', impact='Roubo de sessão via XSS ou canal inseguro.', owasp='A07:2021'),
    R('CIS-API-001', 'CORS permissivo', 'MEDIUM', 'API', 'CWE-942', AG['api'], r'''(?i)(?:allow_origins\s*=\s*\[\s*['"]\*['"]|Access-Control-Allow-Origin['"]?\s*[:,]\s*['"]\*|origin\s*:\s*(?:['"]\*['"]|true)\b|CORS_ALLOW_ALL_ORIGINS\s*=\s*True|CORS_ORIGIN_ALLOW_ALL\s*=\s*True)''', CODE | CONFIG_EXT,
      evidence='Política CORS aceita qualquer origem.', remediation='Restrinja origens a uma allowlist explícita; nunca combine * com credenciais.', impact='Leitura cross-origin de respostas autenticadas.', owasp='API8:2023'),
    R('CIS-API-002', 'Modo debug habilitado', 'MEDIUM', 'Configuração', 'CWE-489', AG['api'], r'''(?:\.run\s*\([^)]*debug\s*=\s*True|^\s*DEBUG\s*=\s*True\b|['"]?debug['"]?\s*:\s*true\b|FLASK_DEBUG\s*=\s*1)''', CODE | CONFIG_EXT,
      evidence='Debug ativo em código/configuração.', remediation='Desative debug fora de desenvolvimento, controlando por variável de ambiente.', impact='Exposição de stack traces, console interativo (Werkzeug) e segredos.', owasp='A05:2021'),
    R('CIS-API-003', 'Serviço vinculado a todas as interfaces', 'LOW', 'Configuração', 'CWE-1327', AG['api'], r'''(?:host\s*=\s*['"]0\.0\.0\.0['"]|--host[ =]0\.0\.0\.0|listen\s*\(\s*\d+\s*,\s*['"]0\.0\.0\.0['"])''', CODE | {'.sh', '.yml', '.yaml', '.toml'} ,
      confidence='LOW', evidence='Bind em 0.0.0.0.', remediation='Confirme a necessidade; em produção, exponha via proxy reverso com firewall.', impact='Exposição não intencional do serviço na rede.'),
    R('CIS-PY-007', 'Arquivo temporário previsível', 'LOW', 'Código', 'CWE-377', AG['code'], r'\btempfile\.mktemp\s*\(', PY,
      evidence='tempfile.mktemp é sujeito a condição de corrida.', remediation='Use tempfile.mkstemp ou NamedTemporaryFile.', impact='Condição de corrida/sobrescrita de arquivos.'),
    R('CIS-PY-012', 'Template renderizado a partir de string', 'MEDIUM', 'Código', 'CWE-1336', AG['code'], r'\brender_template_string\s*\(\s*(?![\'"])', PY,
      evidence='render_template_string com argumento dinâmico.', remediation='Use templates estáticos e passe dados como contexto.', impact='Server-Side Template Injection e execução remota.', owasp='A03:2021'),
    R('CIS-PY-013', 'Marcação manual de HTML seguro', 'MEDIUM', 'Código', 'CWE-79', AG['code'], r'(?:\bmark_safe\s*\(|\bMarkup\s*\(|\|\s*safe\b)', PY | {'.html', '.htm'}, confidence='LOW',
      evidence='Escape automático desativado explicitamente.', remediation='Garanta que o conteúdo foi sanitizado; prefira escape automático.', impact='XSS armazenado/refletido.', owasp='A03:2021'),
    R('CIS-IAC-001', 'Imagem de container com tag mutável', 'LOW', 'Infraestrutura', 'CWE-1104', AG['infra'], r'(?i)^\s*FROM\s+\S+:latest\b', names={'Dockerfile'}, exts={'.dockerfile'},
      evidence='Diretiva FROM com tag latest.', remediation='Fixe versão ou digest e mantenha processo de atualização.', impact='Builds não reprodutíveis e introdução silenciosa de vulnerabilidades.'),
    R('CIS-IAC-003', 'Download remoto via ADD', 'LOW', 'Infraestrutura', 'CWE-829', AG['infra'], r'(?i)^\s*ADD\s+https?://', names={'Dockerfile'}, exts={'.dockerfile'},
      evidence='ADD com URL remota.', remediation='Use COPY de artefatos verificados ou baixe com verificação de checksum.', impact='Integridade da cadeia de build comprometida.'),
    R('CIS-IAC-004', 'Container privilegiado', 'HIGH', 'Infraestrutura', 'CWE-250', AG['infra'], r'(?i)^\s*privileged\s*:\s*true\b', {'.yml', '.yaml'},
      evidence='privileged: true em manifesto.', remediation='Remova o modo privilegiado e conceda apenas capabilities necessárias.', impact='Fuga de container e comprometimento do host.', conditions='Comprometimento da aplicação no container.'),
    R('CIS-IAC-005', 'Configuração de pod insegura', 'MEDIUM', 'Infraestrutura', 'CWE-250', AG['infra'], r'(?i)^\s*(?:allowPrivilegeEscalation\s*:\s*true|runAsUser\s*:\s*0\b|hostNetwork\s*:\s*true|hostPID\s*:\s*true)', {'.yml', '.yaml'},
      evidence='Contexto de segurança permissivo.', remediation='Use runAsNonRoot, allowPrivilegeEscalation: false e evite namespaces do host.', impact='Escalonamento de privilégios.'),
    R('CIS-IAC-006', 'Regra de rede aberta para a Internet', 'MEDIUM', 'Infraestrutura', 'CWE-284', AG['infra'], r'''['"]0\.0\.0\.0/0['"]''', {'.tf', '.hcl', '.json', '.yml', '.yaml'},
      confidence='LOW', evidence='CIDR 0.0.0.0/0 em definição de infraestrutura.', remediation='Restrinja a origem a faixas conhecidas; exponha somente portas necessárias.', impact='Superfície de ataque ampliada.'),
    R('CIS-IAC-007', 'Execução de script remoto por pipe', 'MEDIUM', 'Infraestrutura', 'CWE-494', AG['infra'], r'(?i)(?:curl|wget)\s[^|\n]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b', {'.sh', '.bash', '.dockerfile', '.yml', '.yaml', '.md'}, names={'Dockerfile'},
      evidence='Download canalizado diretamente para o shell.', remediation='Baixe, verifique checksum/assinatura e só então execute.', impact='Execução de código não verificado.'),
    R('CIS-IAC-008', 'Armazenamento com ACL pública', 'HIGH', 'Infraestrutura', 'CWE-732', AG['infra'], r'''(?i)acl\s*=\s*['"]public-read(?:-write)?['"]|PublicAccessBlockConfiguration.*false''', {'.tf', '.hcl', '.json', '.yml', '.yaml'},
      evidence='Bucket/objeto com ACL pública.', remediation='Bloqueie acesso público e conceda leitura via URLs assinadas.', impact='Vazamento de dados armazenados.'),
    R('CIS-PRIV-001', 'Possível registro de dado sensível em log', 'MEDIUM', 'Privacidade', 'CWE-532', AG['privacy'],
      r'''(?i)(?:\blog(?:ger)?\.\w+|\bconsole\.(?:log|info|debug|warn|error)|\bprint)\s*\(.*\b(?:password|senha|passwd|cpf|cnpj|credit_?card|cart[aã]o|cvv|token|secret|ssn)\b''', CODE,
      confidence='LOW', evidence='Chamada de log/print envolvendo campo sensível.', remediation='Remova ou mascare dados pessoais/sensíveis antes de registrar (LGPD art. 46).',
      impact='Vazamento de dados pessoais ou credenciais via logs.', tests='Teste que captura logs e verifica ausência do campo sensível.', owasp='A09:2021'),
    R('CIS-PRIV-002', 'CPF literal no código', 'LOW', 'Privacidade', 'CWE-359', AG['privacy'], r'(?<!\d)\d{3}\.\d{3}\.\d{3}-\d{2}(?!\d)', CODE | CONFIG_EXT, confidence='LOW',
      evidence='Padrão de CPF encontrado (valor não reproduzido).', remediation='Remova dados pessoais reais do código; use dados sintéticos.', impact='Exposição de dado pessoal (LGPD).'),
    R('CIS-AI-001', 'Ferramenta de agente com execução de código', 'HIGH', 'IA', 'CWE-94', AG['ai'],
      r'(?:PythonREPLTool|PythonAstREPLTool|ShellTool|allow_dangerous_code\s*=\s*True|allow_dangerous_requests\s*=\s*True|create_pandas_dataframe_agent)', PY | JS,
      evidence='Agente LLM com capacidade de executar código/requisições arbitrárias.', remediation='Remova a ferramenta ou isole-a em sandbox sem rede/segredos, com aprovação humana.',
      impact='Prompt injection convertida em execução remota de código.', conditions='Conteúdo não confiável alcança o prompt do agente.', owasp='LLM06:2025'),
    R('CIS-AI-002', 'Prompt construído com entrada do usuário', 'MEDIUM', 'IA', 'CWE-1427', AG['ai'],
      r'''(?i)(?:system_prompt|prompt|messages|instruction)\w*\s*(?:=|\+=)\s*f?['"`].*(?:\{|\$\{)\s*(?:request|req\.|user|input|query|body|params|message)''', PY | JS,
      confidence='LOW', evidence='Interpolação de entrada externa no prompt.', remediation='Separe instruções de dados (roles distintos), delimite conteúdo não confiável e valide saídas.',
      impact='Prompt injection: desvio de instruções e vazamento de contexto.', owasp='LLM01:2025'),
    R('CIS-AI-003', 'Saída de LLM executada ou interpretada', 'HIGH', 'IA', 'CWE-94', AG['ai'], r'(?:eval|exec)\s*\(\s*(?:response|completion|output|result|answer|llm|chain)\w*', PY | JS,
      evidence='Resultado de modelo passado a avaliação dinâmica.', remediation='Trate a saída do modelo como dado não confiável; nunca execute.', impact='Execução remota via prompt injection.', owasp='LLM05:2025'),
    R('CIS-QUAL-001', 'Marcador de pendência de segurança', 'INFO', 'Qualidade', 'CWE-1068', AG['quality'], r'(?i)\b(?:TODO|FIXME|HACK|XXX)\b.*\b(?:secur|auth|senha|password|vuln|insecure|insegur|token|csrf|xss|sql)', CODE,
      confidence='LOW', evidence='Comentário indica pendência relacionada à segurança.', remediation='Converta em item rastreável e resolva antes da publicação.', impact='Controle de segurança incompleto.'),
]


def _f(rule: Rule, path, line, evidence=None, **override):
    data = dict(rule=rule.id, title=rule.title, severity=rule.severity, category=rule.category, file=path, line=line, cwe=rule.cwe,
                evidence=evidence or rule.evidence, remediation=rule.remediation, confidence=rule.confidence, scanner='cis-static',
                description=rule.description or rule.title + '.', impact=rule.impact, conditions=rule.conditions, agent=rule.agent,
                tests=rule.tests, references=tuple(x for x in (REFS.get(rule.cwe) or f'https://cwe.mitre.org/data/definitions/{rule.cwe.split("-")[-1]}.html',
                                                                 f'OWASP {rule.owasp}' if rule.owasp else '') if x))
    data.update(override)
    return Finding(**data)


SECRET_RULE = Rule('CIS-SEC-001', 'Possível credencial embutida', 'HIGH', 'Credenciais', 'CWE-798', AG['secrets'], None,
                   evidence='Valor sensível omitido integralmente.', remediation='Confirme a exposição; revogue e rotacione a credencial, use um gestor de segredos.',
                   description='Um valor com formato de credencial foi encontrado no código ou configuração versionada.',
                   impact='Acesso indevido a serviços ou dados protegidos pela credencial.', conditions='O repositório ou artefato é acessível a terceiros (inclusive histórico Git).',
                   tests='Varredura de segredos no pipeline (pre-commit) deve passar sem ocorrências.', owasp='A07:2021')
ENV_FILE_RULE = Rule('CIS-SEC-002', 'Arquivo de ambiente incluído no projeto', 'MEDIUM', 'Credenciais', 'CWE-538', AG['secrets'], None,
                     evidence='Arquivo .env presente no snapshot analisado.', remediation='Remova o arquivo do versionamento, adicione ao .gitignore e rotacione segredos contidos.',
                     impact='Exposição de configuração sensível.', owasp='A05:2021')
DOCKER_USER_RULE = Rule('CIS-IAC-002', 'Container executa como root', 'MEDIUM', 'Infraestrutura', 'CWE-250', AG['infra'], None,
                        evidence='Dockerfile sem diretiva USER não-root.', remediation='Crie usuário sem privilégios e declare USER antes do ENTRYPOINT/CMD.',
                        impact='Comprometimento da aplicação concede root no container.')
ROUTE_RULE = Rule('CIS-AUTHZ-001', 'Endpoint mutável sem controle de acesso aparente', 'LOW', 'Autorização', 'CWE-862', AG['authz'], None, confidence='LOW',
                  evidence='Nenhum decorator, dependência ou middleware de autenticação identificado na definição da rota.',
                  remediation='Confirme se a rota deve ser pública; caso contrário aplique autenticação e verificação de permissão por recurso.',
                  description='Heurística: a rota altera estado e não apresenta controle de acesso visível na sua declaração. Controles globais (middleware) podem existir.',
                  impact='Ações não autorizadas (Broken Access Control).', conditions='Rota exposta sem middleware global de autenticação.', tests='Teste de API sem credenciais esperando 401/403.', owasp='API5:2023')

PY_RULES = {
    'eval': Rule('CIS-PY-001', 'Execução dinâmica de código', 'HIGH', 'Código', 'CWE-95', AG['code'], None, evidence='Chamada de execução dinâmica detectada por AST.',
                 remediation='Elimine a avaliação de conteúdo não confiável; use parsing e operações explícitas (ast.literal_eval, json).',
                 description='eval/exec interpreta strings como código Python.', impact='Execução arbitrária de código no servidor.', conditions='Argumento influenciado por entrada externa.',
                 tests='Teste com payload "__import__(\'os\')" garantindo rejeição.', owasp='A03:2021'),
    'shell': Rule('CIS-PY-002', 'Execução de comando via shell', 'HIGH', 'Código', 'CWE-78', AG['code'], None, evidence='Chamada de shell detectada por AST.',
                  remediation='Use argumentos separados, sem shell, com entradas validadas.', impact='Injeção de comandos no sistema operacional.',
                  conditions='Partes do comando derivadas de entrada externa.', tests='Teste com "; id" no parâmetro esperando tratamento literal.', owasp='A03:2021'),
    'pickle': Rule('CIS-PY-003', 'Desserialização que exige revisão', 'HIGH', 'Código', 'CWE-502', AG['code'], None, evidence='API de desserialização potencialmente perigosa.',
                   remediation='Não desserialize dados não confiáveis; use formato de dados seguro (JSON) com validação de esquema.', impact='Execução remota de código.', owasp='A08:2021'),
    'sql': Rule('CIS-PY-004', 'Consulta SQL construída dinamicamente', 'HIGH', 'Banco de dados', 'CWE-89', AG['db'], None, evidence='Expressão dinâmica passada à API de consulta.',
                remediation='Use parâmetros do driver e valide identificadores separadamente.', impact='Leitura/alteração indevida de dados (SQL Injection).',
                conditions='Valores interpolados derivados de entrada externa.', tests="Teste com entrada \"' OR '1'='1\" esperando tratamento literal.", owasp='A03:2021'),
    'yaml': Rule('CIS-PY-005', 'yaml.load sem carregador seguro', 'HIGH', 'Código', 'CWE-502', AG['code'], None, evidence='yaml.load sem SafeLoader.',
                 remediation='Use yaml.safe_load ou Loader=yaml.SafeLoader.', impact='Construção de objetos arbitrários e execução de código.', owasp='A08:2021'),
    'ssrf': Rule('CIS-PY-008', 'Requisição de saída com URL dinâmica', 'LOW', 'API', 'CWE-918', AG['api'], None, confidence='LOW', evidence='URL não literal em cliente HTTP.',
                 remediation='Valide a URL contra allowlist de hosts/esquemas e bloqueie IPs internos (SSRF).', impact='Acesso a serviços internos/metadados de nuvem.', owasp='A10:2021'),
    'xml': Rule('CIS-PY-011', 'Parser XML sem proteção contra entidades externas', 'LOW', 'Código', 'CWE-611', AG['code'], None, confidence='LOW', evidence='Parser XML padrão em uso.',
                remediation='Use defusedxml para conteúdo não confiável.', impact='XXE/billion laughs.', owasp='A05:2021'),
    'path': Rule('CIS-PY-020', 'Acesso a arquivo com caminho do usuário', 'HIGH', 'Código', 'CWE-22', AG['code'], None, evidence='Caminho de arquivo derivado de entrada do usuário (fluxo de dados).',
                 remediation='Valide contra allowlist, use os.path.basename/secure_filename e confine a um diretório base com os.path.realpath.', impact='Leitura/escrita de arquivos fora do escopo (path traversal).',
                 conditions='Componente do caminho controlado pelo usuário.', tests='Teste com "../../etc/passwd" esperando rejeição.', owasp='A01:2021'),
    'bare': Rule('CIS-QUAL-002', 'Captura genérica de exceção', 'INFO', 'Qualidade', 'CWE-396', AG['quality'], None, confidence='HIGH', evidence='except sem tipo.',
                 remediation='Capture exceções específicas e registre falhas.', impact='Falhas de segurança silenciadas.'),
    'long': Rule('CIS-QUAL-003', 'Função extensa', 'INFO', 'Qualidade', 'CWE-1080', AG['quality'], None, confidence='HIGH', evidence='Função com mais de 80 linhas.',
                 remediation='Divida em funções menores e testáveis.', impact='Dificulta revisão de segurança e testes.'),
}
HTTP_CALLS = {'requests.get', 'requests.post', 'requests.put', 'requests.delete', 'requests.request', 'httpx.get', 'httpx.post', 'urllib.request.urlopen', 'urlopen'}
XML_CALLS = {'xml.etree.ElementTree.parse', 'xml.etree.ElementTree.fromstring', 'ET.parse', 'ET.fromstring', 'etree.parse', 'etree.fromstring', 'xml.dom.minidom.parse', 'minidom.parseString', 'xml.sax.parse'}
AUTH_HINT = re.compile(r'(?i)auth|login|current_user|get_user|require|permission|verify|token|jwt|session|admin|security|guard|protect')
PY_ROUTE = re.compile(r'(?i)^(?:app|router|api|bp|blueprint|\w+)\.(get|post|put|patch|delete|route)$')
JS_ROUTE = re.compile(r'''\b(?:app|router|server|api)\.(get|post|put|patch|delete|all)\s*\(\s*['"`]([^'"`]{1,200})['"`]\s*,(.*)''')


def secret_lines(path, text):
    """Linhas com indício de credencial (usadas também para mascarar o explorador de código)."""
    lines = []
    is_env = PurePosixPath(path).name.startswith('.env')
    for i, line in enumerate(text.splitlines(), 1):
        match = SECRET.search(line)
        env = ENV_SECRET.search(line) if is_env else None
        value = (match or env).group(1).strip(' "\'') if (match or env) else ''
        if any(p.search(line) for p in TOKEN_PATTERNS) or (value and not PLACEHOLDER.match(value) and len(set(value)) > 3):
            lines.append(i)
    return lines


def _python_findings(path, text, tree, routes, flows=None):
    flow_list = _taint.analyze(path, text, tree)
    if flows is not None:
        flows.extend(flow_list)
    taint_by_line = {}
    for fl in flow_list:
        taint_by_line.setdefault(fl['sink_line'], fl)
    taint_hit = set()

    def enrich(finding):
        fl = taint_by_line.get(finding.line)
        if fl:
            taint_hit.add(finding.line)
            d = dict(rule=finding.rule, title=finding.title, severity='CRITICAL' if fl['severity'] == 'CRITICAL' else finding.severity,
                     category=finding.category, file=path, line=finding.line, cwe=finding.cwe, confidence='HIGH', scanner='cis-static',
                     evidence=f"Fluxo confirmado: {fl['source_kind']} (linha {fl['source_line']}) alcança este ponto sem sanitização.",
                     remediation=finding.remediation, description=finding.description, impact=finding.impact, conditions=finding.conditions,
                     agent=finding.agent, tests=finding.tests, references=finding.references, end_line=finding.end_line)
            return Finding(**d)
        return finding

    for node in ast.walk(tree):
        if isinstance(node, ast.ExceptHandler) and node.type is None:
            yield enrich(_f(PY_RULES['bare'], path, node.lineno))
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            end = getattr(node, 'end_lineno', node.lineno)
            if end - node.lineno > 80:
                yield enrich(_f(PY_RULES['long'], path, node.lineno, evidence=f'Função "{node.name}" com {end - node.lineno} linhas.'))
            for deco in node.decorator_list:
                call = deco if isinstance(deco, ast.Call) else None
                name = ast.unparse(call.func if call else deco) if isinstance(call.func if call else deco, (ast.Name, ast.Attribute)) else ''
                m = PY_ROUTE.match(name)
                if not m or not call or not call.args or not isinstance(call.args[0], ast.Constant) or not isinstance(call.args[0].value, str):
                    continue
                method = m.group(1).upper()
                if method == 'ROUTE':
                    methods = next((k.value for k in call.keywords if k.arg == 'methods'), None)
                    method = ','.join(e.value for e in getattr(methods, 'elts', []) if isinstance(e, ast.Constant)) or 'GET'
                others = ' '.join(ast.unparse(d) for d in node.decorator_list if d is not deco)
                params = ast.unparse(node.args)
                kw = ' '.join(ast.unparse(k) for k in call.keywords)
                guarded = bool(AUTH_HINT.search(others) or AUTH_HINT.search(params) or AUTH_HINT.search(kw))
                routes.append({'method': method, 'path': call.args[0].value, 'file': path, 'line': node.lineno, 'handler': node.name, 'auth_visible': guarded, 'framework': 'python'})
                if not guarded and any(x in method for x in ('POST', 'PUT', 'PATCH', 'DELETE')):
                    yield enrich(_f(ROUTE_RULE, path, node.lineno, evidence=f'{method} {call.args[0].value[:120]} → {node.name}()'))
        if not isinstance(node, ast.Call):
            continue
        name = ast.unparse(node.func) if isinstance(node.func, (ast.Name, ast.Attribute)) else ''
        if name in {'eval', 'exec', 'builtins.eval', 'builtins.exec'}:
            literal = node.args and isinstance(node.args[0], ast.Constant)
            yield enrich(_f(PY_RULES['eval'], path, node.lineno, confidence='LOW' if literal else 'MEDIUM'))
        if name in {'os.system', 'os.popen'} or (name.startswith('subprocess.') and any(k.arg == 'shell' and isinstance(k.value, ast.Constant) and k.value.value is True for k in node.keywords)):
            yield enrich(_f(PY_RULES['shell'], path, node.lineno))
        if name in {'pickle.load', 'pickle.loads', 'dill.load', 'dill.loads', 'cPickle.loads', 'marshal.loads', 'shelve.open', 'jsonpickle.decode'}:
            yield enrich(_f(PY_RULES['pickle'], path, node.lineno))
        if name.endswith(('.execute', '.executemany', '.raw', '.executescript')) and node.args and (
                isinstance(node.args[0], ast.JoinedStr) or isinstance(node.args[0], ast.BinOp) and isinstance(node.args[0].op, (ast.Add, ast.Mod))
                or isinstance(node.args[0], ast.Call) and isinstance(node.args[0].func, ast.Attribute) and node.args[0].func.attr == 'format'):
            # Com parâmetros fornecidos, a interpolação costuma ser de identificadores: menor confiança.
            parametrized = len(node.args) > 1 or any(k.arg in {'params', 'parameters'} for k in node.keywords)
            yield enrich(_f(PY_RULES['sql'], path, node.lineno, confidence='LOW' if parametrized else 'MEDIUM',
                     evidence='Expressão dinâmica passada à API de consulta' + (' (parâmetros também fornecidos: verifique se só identificadores validados são interpolados).' if parametrized else '.')))
        if name in {'yaml.load', 'yaml.load_all'}:
            loader = next((ast.unparse(k.value) for k in node.keywords if k.arg == 'Loader'), '')
            if len(node.args) < 2 and 'Safe' not in loader:
                yield enrich(_f(PY_RULES['yaml'], path, node.lineno))
        if name in HTTP_CALLS and node.args and not isinstance(node.args[0], ast.Constant):
            yield enrich(_f(PY_RULES['ssrf'], path, node.lineno))
        if name in XML_CALLS:
            yield enrich(_f(PY_RULES['xml'], path, node.lineno))
    # Sinks confirmados por fluxo de dados que as regras por nó não cobrem (ex.: path traversal).
    for line_no, fl in taint_by_line.items():
        if line_no in taint_hit:
            continue
        if fl['sink'] == 'path':
            yield _f(PY_RULES['path'], path, line_no, confidence='HIGH',
                     evidence=f"Fluxo confirmado: {fl['source_kind']} (linha {fl['source_line']}) compõe o caminho do arquivo.")


def findings_for(path: str, text: str, routes=None, flows=None):
    """Gera achados para um arquivo. ``routes`` (lista) recebe o inventário de endpoints."""
    routes = routes if routes is not None else []
    p = PurePosixPath(path)
    suffix = p.suffix.lower(); name = p.name
    is_dockerfile = name == 'Dockerfile' or name.startswith('Dockerfile.') or suffix == '.dockerfile'
    in_test = bool(TEST_PATH.search(path))
    for line_no in secret_lines(path, text):
        yield _f(SECRET_RULE, path, line_no, confidence='LOW' if in_test else 'MEDIUM')
    if name.startswith('.env') and not any(x in name for x in ('example', 'sample', 'template', 'dist')):
        yield _f(ENV_FILE_RULE, path, 1)
    lines = text.splitlines()
    applicable = [r for r in LINE_RULES if suffix in r.exts or name in r.names or (is_dockerfile and ('Dockerfile' in r.names or '.dockerfile' in r.exts))]
    for i, line in enumerate(lines, 1):
        if len(line) > 4000:
            continue
        for rule in applicable:
            if rule.pattern.search(line):
                yield _f(rule, path, i, confidence='LOW' if in_test else rule.confidence)
        if suffix in JS and (m := JS_ROUTE.search(line)):
            method, route_path, rest = m.group(1).upper(), m.group(2), m.group(3)
            guarded = bool(AUTH_HINT.search(rest.split('=>')[0].split('function')[0]))
            routes.append({'method': method, 'path': route_path, 'file': path, 'line': i, 'handler': '', 'auth_visible': guarded, 'framework': 'express'})
            if not guarded and method in {'POST', 'PUT', 'PATCH', 'DELETE'}:
                yield _f(ROUTE_RULE, path, i, evidence=f'{method} {route_path[:120]}')
    if is_dockerfile and any(re.match(r'(?i)^\s*FROM\b', ln) for ln in lines):
        users = [ln for ln in lines if re.match(r'(?i)^\s*USER\s+', ln)]
        if not users or re.match(r'(?i)^\s*USER\s+(?:root|0)\b', users[-1]):
            yield _f(DOCKER_USER_RULE, path, 1)
    if suffix == '.py':
        try:
            tree = ast.parse(text)
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            return
        yield from _python_findings(path, text, tree, routes, flows)


@dataclass
class SourceFile:
    path: str
    text: str
    size: int
    lines: int
    language: str


def iter_files(root: Path, stats: Counter, manifests: list, skipped: list | None = None):
    """Percorre a árvore sem seguir links, aplicando exclusões e limites."""
    for file in sorted(root.rglob('*')):
        rel = file.relative_to(root); path = rel.as_posix()
        if file.is_symlink() or not file.is_file():
            continue
        stats['discovered'] += 1
        if any(p.casefold() in SKIP for p in rel.parts):
            stats['excluded'] += 1
            if skipped is not None and len(skipped) < 300:
                skipped.append({'file': path, 'reason': 'excluded'})
            continue
        if file.name in MANIFESTS or file.name.startswith('Dockerfile') or file.name.startswith('requirements'):
            manifests.append(path)
        suffix = file.suffix.lower()
        if suffix not in EXT and file.name not in MANIFESTS and not file.name.startswith(('.env', 'Dockerfile')):
            stats['unsupported'] += 1
            if skipped is not None and len(skipped) < 300:
                skipped.append({'file': path, 'reason': 'unsupported'})
            continue
        if file.stat().st_size > MAX_FILE:
            stats['oversized'] += 1
            if skipped is not None and len(skipped) < 300:
                skipped.append({'file': path, 'reason': 'oversized'})
            continue
        try:
            text = file.read_text(encoding='utf-8-sig')
        except (UnicodeError, OSError):
            stats['unreadable'] += 1
            if skipped is not None and len(skipped) < 300:
                skipped.append({'file': path, 'reason': 'unreadable'})
            continue
        if '\x00' in text:
            stats['unreadable'] += 1
            if skipped is not None and len(skipped) < 300:
                skipped.append({'file': path, 'reason': 'binary'})
            continue
        n = len(text.splitlines())
        stats['scanned'] += 1; stats['lines'] += n
        lang = 'Dockerfile' if file.name.startswith('Dockerfile') else LANGUAGES.get(suffix, suffix or file.name)
        yield SourceFile(path, text, file.stat().st_size, n, lang)


def scan_files(files, stats: Counter, enabled_agents=None, routes=None, flows=None):
    findings = []
    for sf in files:
        if sf.path.endswith('.py'):
            try:
                ast.parse(sf.text)
            except (SyntaxError, ValueError, RecursionError, MemoryError):
                stats['python_parse_failed'] += 1
        try:
            for finding in findings_for(sf.path, sf.text, routes, flows):
                if enabled_agents is not None and finding.agent not in enabled_agents:
                    continue
                if len(findings) >= MAX_FINDINGS:
                    stats['finding_limit'] = 1
                    break
                findings.append(finding.to_dict())
        except (RecursionError, ValueError, MemoryError):
            stats['analysis_error'] += 1
    return findings


def scan_tree(root: Path):
    """Compatibilidade 0.1: retorna (findings, stats, languages, manifests, warnings)."""
    stats = Counter(); manifests = []
    files = list(iter_files(root, stats, manifests))
    langs = Counter(Path(f.path).suffix or Path(f.path).name for f in files)
    findings = scan_files(files, stats)
    warnings = []
    if stats['finding_limit']:
        warnings.append('Limite de achados atingido; resultados truncados.')
    if stats['python_parse_failed'] or stats['analysis_error']:
        warnings.append('Parte da análise sintática não pôde ser concluída.')
    return findings, dict(stats), dict(langs), manifests, warnings


def rule_catalog():
    """Catálogo público das regras determinísticas (para documentação e UI)."""
    rules = LINE_RULES + [SECRET_RULE, ENV_FILE_RULE, DOCKER_USER_RULE, ROUTE_RULE] + list(PY_RULES.values())
    return [{'id': r.id, 'title': r.title, 'severity': r.severity, 'category': r.category, 'cwe': r.cwe, 'agent': r.agent, 'confidence': r.confidence, 'owasp': r.owasp} for r in rules]
