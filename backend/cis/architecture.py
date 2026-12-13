"""Inteligência arquitetural determinística.

Produz: inventário tecnológico, componentes e relações (com evidência arquivo:linha),
fronteiras de confiança, grafo de módulos (imports), métricas de acoplamento e
débitos técnicos. Relações sem evidência direta são marcadas como ``inferred``.
"""
import ast
import re
from collections import Counter, defaultdict
from pathlib import PurePosixPath

from .scanners import TEST_PATH

# assinatura -> (tipo de componente, rótulo)
SIGNATURES = {
    # backends
    'fastapi': ('backend', 'FastAPI'), 'flask': ('backend', 'Flask'), 'django': ('backend', 'Django'), 'starlette': ('backend', 'Starlette'),
    'express': ('backend', 'Express'), '@nestjs/core': ('backend', 'NestJS'), 'koa': ('backend', 'Koa'), 'fastify': ('backend', 'Fastify'),
    'spring-boot': ('backend', 'Spring Boot'), 'gin-gonic/gin': ('backend', 'Gin'), 'laravel/framework': ('backend', 'Laravel'),
    # frontends
    'react': ('frontend', 'React'), 'vue': ('frontend', 'Vue'), 'svelte': ('frontend', 'Svelte'), '@angular/core': ('frontend', 'Angular'),
    'next': ('frontend', 'Next.js'), 'nuxt': ('frontend', 'Nuxt'), 'vite': ('frontend', 'Vite'),
    # dados
    'sqlite3': ('database', 'SQLite'), 'psycopg2': ('database', 'PostgreSQL'), 'psycopg': ('database', 'PostgreSQL'), 'asyncpg': ('database', 'PostgreSQL'),
    'pg': ('database', 'PostgreSQL'), 'mysql': ('database', 'MySQL'), 'mysql2': ('database', 'MySQL'), 'pymysql': ('database', 'MySQL'),
    'pymongo': ('database', 'MongoDB'), 'mongoose': ('database', 'MongoDB'), 'mongodb': ('database', 'MongoDB'), 'sqlalchemy': ('database', 'SQL (SQLAlchemy)'),
    '@prisma/client': ('database', 'Prisma'), 'prisma': ('database', 'Prisma'), 'libsql': ('database', 'Turso/libSQL'), '@libsql/client': ('database', 'Turso/libSQL'),
    'redis': ('cache', 'Redis'), 'ioredis': ('cache', 'Redis'),
    # filas
    'celery': ('queue', 'Celery'), 'pika': ('queue', 'RabbitMQ'), 'amqplib': ('queue', 'RabbitMQ'), 'kafka': ('queue', 'Kafka'), 'kafkajs': ('queue', 'Kafka'),
    'bullmq': ('queue', 'BullMQ'), 'rq': ('queue', 'RQ'),
    # IA
    'openai': ('ai', 'OpenAI'), 'anthropic': ('ai', 'Anthropic'), '@anthropic-ai/sdk': ('ai', 'Anthropic'), 'google.generativeai': ('ai', 'Gemini'),
    'google-generativeai': ('ai', 'Gemini'), 'google.genai': ('ai', 'Gemini'), '@google/generative-ai': ('ai', 'Gemini'), 'groq': ('ai', 'Groq'),
    'groq-sdk': ('ai', 'Groq'), 'ollama': ('ai', 'Ollama'), 'langchain': ('ai', 'LangChain'), 'langgraph': ('ai', 'LangGraph'), 'llama_index': ('ai', 'LlamaIndex'),
    # autenticação
    'jwt': ('auth', 'JWT'), 'jose': ('auth', 'JOSE/JWT'), 'jsonwebtoken': ('auth', 'JWT'), 'passport': ('auth', 'Passport'), 'authlib': ('auth', 'Authlib/OAuth'),
    'flask_login': ('auth', 'Flask-Login'), 'next-auth': ('auth', 'NextAuth'), 'bcrypt': ('auth', 'bcrypt'), 'passlib': ('auth', 'Passlib'), 'argon2': ('auth', 'Argon2'),
    # armazenamento
    'boto3': ('storage', 'AWS SDK'), '@aws-sdk/client-s3': ('storage', 'Amazon S3'), 'google.cloud.storage': ('storage', 'Google Cloud Storage'), 'minio': ('storage', 'MinIO'),
    # HTTP de saída
    'requests': ('http_client', 'HTTP client'), 'httpx': ('http_client', 'HTTP client'), 'axios': ('http_client', 'HTTP client'), 'aiohttp': ('http_client', 'HTTP client'),
}
TYPE_LABEL = {'frontend': 'Frontend', 'backend': 'Backend / API', 'database': 'Banco de dados', 'cache': 'Cache', 'queue': 'Fila', 'ai': 'Provedor de IA',
              'auth': 'Autenticação', 'storage': 'Armazenamento', 'external': 'Serviço externo', 'container': 'Container', 'client': 'Usuário / Internet', 'iac': 'Infraestrutura'}
BOUNDARY = {'client': 'internet', 'frontend': 'cliente', 'backend': 'aplicação', 'auth': 'aplicação', 'queue': 'aplicação', 'database': 'dados', 'cache': 'dados',
            'storage': 'dados', 'ai': 'terceiros', 'external': 'terceiros', 'container': 'infraestrutura', 'iac': 'infraestrutura'}
PY_IMPORT = re.compile(r'^\s*(?:from\s+(\.*[\w.]*)\s+import\s+\(?([\w\s,]+)|import\s+([\w.]+))')
JS_IMPORT = re.compile(r'''(?:import\s+(?:[\w*{}\s,]+\s+from\s+)?|require\s*\(\s*|import\s*\(\s*)['"]([^'"]+)['"]''')
URL = re.compile(r'''['"`](https?://([A-Za-z0-9.-]+\.[A-Za-z]{2,})(?::\d+)?[^'"`\s]*)['"`]''')
LOCAL_HOSTS = re.compile(r'(?i)(localhost|127\.0\.0\.1|example\.(com|org)|schemas?\.|w3\.org|json-schema|xmlns|github\.com/[^/]+/[^/]+/(issues|blob)|cwe\.mitre|owasp\.org|semver\.org)')
USAGE = re.compile(r'(url|host|endpoint|base|fetch|request|\.get\(|\.post\(|urlopen|connect|client|axios|websocket)')
DOC_CONTEXT = re.compile(r'(homepage|reference|docs?\b|documenta|see |ver |license|#)')
IAC_NAMES = re.compile(r'(?i)(^|/)(Dockerfile[^/]*|docker-compose[^/]*\.ya?ml|compose\.ya?ml|.*\.tf|.*\.hcl|k8s/.*\.ya?ml|kubernetes/.*\.ya?ml|helm/.*|.*\.bicep|serverless\.ya?ml|template\.ya?ml|\.github/workflows/.*\.ya?ml)$')


def _module_name(path):
    p = PurePosixPath(path)
    return '.'.join(p.with_suffix('').parts).removesuffix('.__init__')


def analyze(files, routes):
    """``files``: SourceFile[]; ``routes``: inventário de endpoints coletado pelas regras."""
    components = {}
    evidence = defaultdict(list)
    comp_files = defaultdict(set)
    frameworks = Counter()
    iac = []
    external_hosts = {}
    py_modules = {_module_name(f.path): f.path for f in files if f.path.endswith('.py')}
    js_files = {f.path for f in files if PurePosixPath(f.path).suffix in {'.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.vue'}}
    graph = defaultdict(set)
    debt = {'todo': 0, 'large_files': [], 'long_functions': 0, 'bare_except': 0}

    def add(sig_key, path, line):
        ctype, label = SIGNATURES[sig_key]
        if ctype == 'http_client':
            return  # clientes HTTP não são componentes; hosts externos vêm das URLs
        cid = f'{ctype}:{label}'
        components.setdefault(cid, {'id': cid, 'type': ctype, 'label': label, 'kind': TYPE_LABEL[ctype], 'boundary': BOUNDARY.get(ctype, 'aplicação')})
        if len(evidence[cid]) < 8:
            evidence[cid].append({'file': path, 'line': line})
        comp_files[cid].add(path)
        if ctype in {'backend', 'frontend'}:
            frameworks[label] += 1

    for f in files:
        p = PurePosixPath(f.path)
        if IAC_NAMES.search(f.path):
            iac.append(f.path)
        if f.lines > 800:
            debt['large_files'].append({'file': f.path, 'lines': f.lines})
        lines = f.text.splitlines()
        if p.name == 'package.json':
            for i, line in enumerate(lines, 1):
                m = re.match(r'\s*"(@?[A-Za-z0-9._/-]+)"\s*:\s*"', line)
                if m and m.group(1) in SIGNATURES:
                    add(m.group(1), f.path, i)
            continue
        if re.match(r'^requirements.*\.txt$', p.name) or p.name == 'pyproject.toml':
            for i, line in enumerate(lines, 1):
                m = re.match(r'\s*"?([A-Za-z0-9._-]+)', line)
                if m and m.group(1).lower() in SIGNATURES:
                    add(m.group(1).lower(), f.path, i)
            continue
        if p.name.startswith('Dockerfile') or p.name in {'docker-compose.yml', 'docker-compose.yaml', 'compose.yml', 'compose.yaml'}:
            cid = 'container:Docker'
            components.setdefault(cid, {'id': cid, 'type': 'container', 'label': 'Docker', 'kind': TYPE_LABEL['container'], 'boundary': 'infraestrutura'})
            evidence[cid].append({'file': f.path, 'line': 1}); comp_files[cid].add(f.path)
        for i, line in enumerate(lines, 1):
            if len(line) > 2000:
                continue
            if re.search(r'\b(TODO|FIXME|HACK|XXX)\b', line):
                debt['todo'] += 1
            if p.suffix == '.py':
                m = PY_IMPORT.match(line)
                if m:
                    mod = m.group(1) if m.group(1) is not None else m.group(3)
                    names = [n.strip() for n in (m.group(2) or '').split(',') if n.strip()]
                    if mod.startswith('.'):
                        # import relativo: resolve a partir do pacote do arquivo atual
                        dots = len(mod) - len(mod.lstrip('.'))
                        pkg = list(PurePosixPath(f.path).parent.parts)
                        pkg = pkg[:len(pkg) - (dots - 1)] if dots > 1 else pkg
                        mod = '.'.join(pkg + ([mod.lstrip('.')] if mod.lstrip('.') else []))
                    else:
                        root_mod = mod.split('.')[0]
                        for key in (mod, '.'.join(mod.split('.')[:2]), '.'.join(mod.split('.')[:3]), root_mod):
                            if key in SIGNATURES:
                                add(key, f.path, i); break
                    candidates = [f'{mod}.{n.split()[0]}' if mod else n.split()[0] for n in names] + [mod]
                    for cand in candidates:
                        target = _resolve_py(cand, py_modules, f.path) if cand else None
                        if target and target != f.path:
                            graph[f.path].add(target)
                            if cand != mod:
                                continue
                            break
            elif f.path in js_files:
                for m in JS_IMPORT.finditer(line):
                    spec = m.group(1)
                    base = '/'.join(spec.split('/')[:2]) if spec.startswith('@') else spec.split('/')[0]
                    if base in SIGNATURES and not spec.startswith('.'):
                        add(base, f.path, i)
                    elif spec.startswith('.'):
                        target = _resolve_js(spec, f.path, js_files)
                        if target:
                            graph[f.path].add(target)
            if p.suffix in {'.py', '.js', '.ts', '.tsx', '.jsx', '.go', '.java', '.rb', '.php', '.mjs'} and not TEST_PATH.search(f.path):
                for m in URL.finditer(line):
                    host = m.group(2).lower()
                    context = (line[:m.start()] + line[m.end():]).lower()
                    usage = host.startswith('api.') or USAGE.search(context)
                    if usage and not DOC_CONTEXT.search(context) and not LOCAL_HOSTS.search(m.group(1)) and len(external_hosts) < 25:
                        external_hosts.setdefault(host, {'file': f.path, 'line': i})

    for host, ev in external_hosts.items():
        cid = f'external:{host}'
        components[cid] = {'id': cid, 'type': 'external', 'label': host, 'kind': TYPE_LABEL['external'], 'boundary': 'terceiros'}
        evidence[cid].append(ev); comp_files[cid].add(ev['file'])

    # Nó de entrada (usuário/Internet) sempre presente quando há rotas ou frontend.
    has_entry = bool(routes) or any(c['type'] in {'frontend', 'backend'} for c in components.values())
    if has_entry:
        components['client:internet'] = {'id': 'client:internet', 'type': 'client', 'label': 'Usuário / Internet', 'kind': TYPE_LABEL['client'], 'boundary': 'internet'}
    if routes and not any(c['type'] == 'backend' for c in components.values()):
        components['backend:API'] = {'id': 'backend:API', 'type': 'backend', 'label': 'API (rotas detectadas)', 'kind': TYPE_LABEL['backend'], 'boundary': 'aplicação'}
        for r in routes[:8]:
            evidence['backend:API'].append({'file': r['file'], 'line': r['line']}); comp_files['backend:API'].add(r['file'])

    # Starlette é a base do FastAPI: evita componente duplicado.
    if 'backend:FastAPI' in components:
        components.pop('backend:Starlette', None)
    edges = []
    backends = [c for c in components.values() if c['type'] == 'backend']
    frontends = [c for c in components.values() if c['type'] == 'frontend' and c['label'] != 'Vite']
    for c in components.values():
        c['evidence'] = evidence.get(c['id'], [])
        c['files'] = sorted(comp_files.get(c['id'], []))[:200]
    for fe in frontends:
        edges.append({'source': 'client:internet', 'target': fe['id'], 'label': 'HTTPS', 'relation': 'inferred', 'sensitive': False})
        for be in backends:
            edges.append({'source': fe['id'], 'target': be['id'], 'label': 'chamadas de API', 'relation': 'inferred', 'sensitive': True})
    for be in backends:
        if not frontends and 'client:internet' in components:
            edges.append({'source': 'client:internet', 'target': be['id'], 'label': f'{len(routes)} rotas' if routes else 'HTTP', 'relation': 'proven' if routes else 'inferred', 'sensitive': True})
        for c in components.values():
            if c['type'] in {'database', 'cache', 'queue', 'ai', 'storage', 'external', 'auth'}:
                shared = comp_files[be['id']] & comp_files[c['id']]
                same_tree = _same_tree(comp_files[be['id']], comp_files[c['id']])
                top = lambda p: PurePosixPath(p).parts[0] if len(PurePosixPath(p).parts) > 1 else ''
                tops_be = {top(x) for x in comp_files[be['id']]}
                code_ev = [e for e in evidence.get(c['id'], []) if PurePosixPath(e['file']).name not in {'package.json', 'requirements.txt', 'pyproject.toml'}]
                same_code = bool(code_ev) and any(top(e['file']) in tops_be for e in code_ev)
                relation = 'proven' if shared or same_tree or same_code else 'inferred'
                sensitive = c['type'] in {'database', 'ai', 'external', 'storage', 'auth'}
                edges.append({'source': be['id'], 'target': c['id'], 'label': {'database': 'dados', 'ai': 'prompts/contexto', 'external': 'requisições', 'auth': 'identidade'}.get(c['type'], 'uso'),
                              'relation': relation, 'sensitive': sensitive})

    for ct in [c for c in components.values() if c['type'] == 'container']:
        for be in backends:
            edges.append({'source': be['id'], 'target': ct['id'], 'label': 'executa em', 'relation': 'inferred', 'sensitive': False})
    entry_points = sorted(routes, key=lambda r: (r['file'], r['line']))[:500]
    metrics = _graph_metrics(graph)
    return {
        'inventory': {'frameworks': sorted(frameworks), 'iac': sorted(iac)[:200], 'external_hosts': sorted(external_hosts),
                      'ai_providers': sorted(c['label'] for c in components.values() if c['type'] == 'ai'),
                      'databases': sorted(c['label'] for c in components.values() if c['type'] in {'database', 'cache'})},
        'components': list(components.values()), 'edges': edges, 'entry_points': entry_points,
        'trust_boundaries': sorted({c['boundary'] for c in components.values()}),
        'modules': metrics, 'debt': {**debt, 'large_files': sorted(debt['large_files'], key=lambda x: -x['lines'])[:20]},
    }


def _same_tree(a, b):
    """Relação comprovada quando o mesmo arquivo de manifesto declara ambos."""
    manifests = {'package.json', 'requirements.txt', 'pyproject.toml'}
    ma = {x for x in a if PurePosixPath(x).name in manifests}
    return bool(ma & {x for x in b if PurePosixPath(x).name in manifests})


def _resolve_py(mod, modules, current):
    if mod in modules:
        return modules[mod]
    # tenta com prefixos de pacote (layout src/ ou backend/)
    for name, path in modules.items():
        if name.endswith('.' + mod) or name == mod + '.__init__':
            return path
    return None


def _resolve_js(spec, current, files):
    base = PurePosixPath(current).parent
    parts = []
    for part in (base / spec).parts:
        if part == '..':
            if parts:
                parts.pop()
        elif part != '.':
            parts.append(part)
    target = '/'.join(parts)
    for cand in (target, *(target + e for e in ('.ts', '.tsx', '.js', '.jsx', '.mjs', '.vue')), *(f'{target}/index{e}' for e in ('.ts', '.tsx', '.js', '.jsx'))):
        if cand in files:
            return cand
    return None


def _graph_metrics(graph):
    nodes = set(graph) | {t for ts in graph.values() for t in ts}
    fan_in = Counter(t for ts in graph.values() for t in ts)
    rows = [{'module': n, 'fan_out': len(graph.get(n, ())), 'fan_in': fan_in.get(n, 0), 'group': PurePosixPath(n).parts[0] if len(PurePosixPath(n).parts) > 1 else '(raiz)'} for n in nodes]
    for r in rows:
        total = r['fan_in'] + r['fan_out']
        r['instability'] = round(r['fan_out'] / total, 2) if total else 0.0
    groups = defaultdict(lambda: {'internal': 0, 'external': 0})
    for src, targets in graph.items():
        gs = PurePosixPath(src).parts[0] if len(PurePosixPath(src).parts) > 1 else '(raiz)'
        for t in targets:
            gt = PurePosixPath(t).parts[0] if len(PurePosixPath(t).parts) > 1 else '(raiz)'
            groups[gs]['internal' if gs == gt else 'external'] += 1
    cohesion = {g: round(v['internal'] / (v['internal'] + v['external']), 2) if (v['internal'] + v['external']) else None for g, v in groups.items()}
    return {'count': len(nodes), 'edges': [{'source': s, 'target': t} for s, ts in graph.items() for t in sorted(ts)][:2000],
            'top_coupled': sorted(rows, key=lambda r: -(r['fan_in'] + r['fan_out']))[:15], 'cycles': _cycles(graph)[:20],
            'group_cohesion': cohesion,
            'notes': 'Coesão por grupo = proporção de imports internos ao diretório de primeiro nível. Imports dinâmicos e aliases de build não são resolvidos.'}


def _cycles(graph):
    """Ciclos simples (DFS limitado) entre módulos internos."""
    found, seen = [], set()
    state = {}

    def dfs(node, stack):
        if len(found) >= 20 or len(stack) > 30:
            return
        state[node] = 1; stack.append(node)
        for nxt in graph.get(node, ()):
            if state.get(nxt) == 1:
                cyc = stack[stack.index(nxt):]
                key = frozenset(cyc)
                if key not in seen:
                    seen.add(key); found.append(cyc + [nxt])
            elif state.get(nxt) is None:
                dfs(nxt, stack)
        stack.pop(); state[node] = 2

    for n in list(graph):
        if state.get(n) is None:
            dfs(n, [])
    return found


def symbols(path, text):
    """Funções e classes de um arquivo (Python via AST; JS/TS via expressões regulares)."""
    out = []
    if path.endswith('.py'):
        try:
            tree = ast.parse(text)
        except (SyntaxError, ValueError, RecursionError):
            return out
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                out.append({'name': node.name, 'kind': 'class' if isinstance(node, ast.ClassDef) else 'function', 'line': node.lineno, 'end_line': getattr(node, 'end_lineno', node.lineno)})
    else:
        pat = re.compile(r'^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?(?:function\s+(\w+)|class\s+(\w+)|(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s*)?(?:\([^)]*\)|\w+)\s*=>)')
        for i, line in enumerate(text.splitlines(), 1):
            m = pat.match(line)
            if m:
                name = m.group(1) or m.group(2) or m.group(3)
                out.append({'name': name, 'kind': 'class' if m.group(2) else 'function', 'line': i, 'end_line': i})
    return sorted(out, key=lambda s: s['line'])
