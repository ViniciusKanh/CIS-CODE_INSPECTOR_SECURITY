"""Rastreamento de dados (taint) intraprocedural para Python, baseado em AST.

Objetivo defensivo: aumentar a precisão dos achados de injeção e sustentar a análise
de caminhos de ataque, mostrando quando um dado controlado pelo usuário (fonte) alcança
uma operação perigosa (sink) sem passar por sanitização. É uma heurística dentro de uma
função: não segue chamadas entre funções nem resolve aliases complexos. Não executa o
código analisado — apenas percorre a árvore sintática.
"""
from __future__ import annotations

import ast
from dataclasses import dataclass, field

# Fontes: expressões cujo valor é influenciado por entrada externa.
SOURCE_ATTRS = (
    'request.args', 'request.form', 'request.values', 'request.json', 'request.data', 'request.files',
    'request.cookies', 'request.headers', 'request.query_params', 'request.path_params', 'request.GET',
    'request.POST', 'request.body', 'request.stream', 'self.request', 'flask.request',
)
SOURCE_CALLS = {'input', 'request.get_json', 'request.get_data', 'request.args.get', 'request.form.get',
                'request.values.get', 'request.headers.get', 'request.cookies.get', 'request.params.get'}
SOURCE_ROOTS = {'request'}  # qualquer atributo/índice de ``request`` é considerado fonte

# Sanitizadores: funções cujo retorno não é mais considerado controlado para o sink em questão.
SANITIZERS = {
    'int', 'float', 'bool', 'len', 'abs', 'round', 'ord', 'hash', 'uuid.UUID',
    'shlex.quote', 'html.escape', 'markupsafe.escape', 'escape', 're.escape', 'urllib.parse.quote',
    'os.path.basename', 'secure_filename', 'werkzeug.utils.secure_filename', 'bleach.clean', 'json.dumps',
}

# Sinks: (nome/condição) -> (identificador do sink, CWE, título, gravidade).
SINK_SIMPLE = {
    'eval': ('code-exec', 'CWE-95', 'Execução dinâmica com dado do usuário', 'CRITICAL'),
    'exec': ('code-exec', 'CWE-95', 'Execução dinâmica com dado do usuário', 'CRITICAL'),
    'os.system': ('os-command', 'CWE-78', 'Comando do sistema com dado do usuário', 'CRITICAL'),
    'os.popen': ('os-command', 'CWE-78', 'Comando do sistema com dado do usuário', 'CRITICAL'),
    'pickle.loads': ('deserialize', 'CWE-502', 'Desserialização de dado do usuário', 'CRITICAL'),
    'pickle.load': ('deserialize', 'CWE-502', 'Desserialização de dado do usuário', 'CRITICAL'),
    'yaml.load': ('deserialize', 'CWE-502', 'yaml.load sobre dado do usuário', 'HIGH'),
    'render_template_string': ('ssti', 'CWE-1336', 'Template renderizado a partir de dado do usuário', 'HIGH'),
    'open': ('path', 'CWE-22', 'Caminho de arquivo derivado de dado do usuário', 'HIGH'),
    'send_file': ('path', 'CWE-22', 'Arquivo servido a partir de dado do usuário', 'HIGH'),
    'send_from_directory': ('path', 'CWE-22', 'Arquivo servido a partir de dado do usuário', 'MEDIUM'),
}
SINK_SUFFIX = {
    '.execute': ('sql', 'CWE-89', 'Consulta SQL com dado do usuário', 'CRITICAL'),
    '.executemany': ('sql', 'CWE-89', 'Consulta SQL com dado do usuário', 'CRITICAL'),
    '.raw': ('sql', 'CWE-89', 'Consulta SQL (raw) com dado do usuário', 'CRITICAL'),
    '.executescript': ('sql', 'CWE-89', 'Script SQL com dado do usuário', 'CRITICAL'),
}
HTTP_SINKS = {'requests.get', 'requests.post', 'requests.request', 'httpx.get', 'httpx.post', 'urllib.request.urlopen', 'urlopen', 'aiohttp.request'}


@dataclass
class Flow:
    file: str
    sink_line: int
    sink: str              # identificador do tipo de sink (os-command, sql, …)
    cwe: str
    title: str
    severity: str
    source_line: int
    source_kind: str       # 'request', 'parâmetro de rota', 'input()', …
    variable: str          # variável que carregou o dado até o sink ('' se direto)
    function: str

    def to_dict(self):
        return {'file': self.file, 'sink_line': self.sink_line, 'sink': self.sink, 'cwe': self.cwe, 'title': self.title,
                'severity': self.severity, 'source_line': self.source_line, 'source_kind': self.source_kind,
                'variable': self.variable, 'function': self.function}


def _unparse(node) -> str:
    try:
        return ast.unparse(node)
    except (ValueError, AttributeError):
        return ''


def _root_name(node):
    while isinstance(node, (ast.Attribute, ast.Subscript)):
        node = node.value
    return node.id if isinstance(node, ast.Name) else None


def _is_sanitizer_call(node) -> bool:
    return isinstance(node, ast.Call) and _unparse(node.func) in SANITIZERS


def _source_kind(node) -> str | None:
    """Retorna o rótulo da fonte se ``node`` for diretamente uma entrada externa."""
    if isinstance(node, ast.Call):
        name = _unparse(node.func)
        if name == 'input':
            return 'input()'
        if name in SOURCE_CALLS or name.endswith('.get') and (_root_name(node.func) in SOURCE_ROOTS):
            return 'request'
    if isinstance(node, (ast.Attribute, ast.Subscript)):
        text = _unparse(node)
        if any(text == s or text.startswith(s + '.') or text.startswith(s + '[') for s in SOURCE_ATTRS):
            return 'request'
        if _root_name(node) in SOURCE_ROOTS:
            return 'request'
    if isinstance(node, ast.Attribute) and _unparse(node) in ('sys.argv',):
        return 'argv'
    if isinstance(node, ast.Subscript) and _unparse(node.value) == 'sys.argv':
        return 'argv'
    return None


class _FunctionTaint(ast.NodeVisitor):
    """Propaga taint dentro de uma função (ordem de aparição; sem análise de fluxo de controle)."""

    def __init__(self, path, func, tainted_params):
        self.path = path
        self.func = func
        # nome da variável -> (linha da origem, rótulo da origem)
        self.tainted: dict[str, tuple[int, str]] = dict(tainted_params)
        self.flows: list[Flow] = []

    def _expr_source(self, node):
        """(linha, rótulo) se a expressão carrega dado controlado; senão None."""
        if node is None:
            return None
        direct = _source_kind(node)
        if direct:
            return (getattr(node, 'lineno', 0), direct)
        if _is_sanitizer_call(node):
            return None
        found = None
        for sub in ast.walk(node):
            if isinstance(sub, ast.Name) and sub.id in self.tainted:
                found = self.tainted[sub.id]
            elif sub is not node:
                k = _source_kind(sub)
                if k:
                    found = (getattr(sub, 'lineno', 0), k)
        return found

    def _assign(self, targets, value):
        src = self._expr_source(value)
        names = [t.id for t in ast.walk(ast.Module(body=targets, type_ignores=[])) if isinstance(t, ast.Name) and isinstance(t.ctx, ast.Store)]
        for name in names:
            if src:
                self.tainted[name] = src
            else:
                self.tainted.pop(name, None)

    def visit_Assign(self, node):
        self._assign(node.targets, node.value)
        self.generic_visit(node)

    def visit_AnnAssign(self, node):
        if node.value is not None:
            self._assign([node.target], node.value)
        self.generic_visit(node)

    def visit_AugAssign(self, node):
        src = self._expr_source(node.value) or self._expr_source(node.target)
        if isinstance(node.target, ast.Name) and src:
            self.tainted[node.target.id] = src
        self.generic_visit(node)

    def visit_Call(self, node):
        self._check_sink(node)
        self.generic_visit(node)

    def _check_sink(self, node):
        name = _unparse(node.func)
        spec = None
        if name in SINK_SIMPLE:
            spec = SINK_SIMPLE[name]
        elif name in HTTP_SINKS:
            spec = ('ssrf', 'CWE-918', 'Requisição de saída com URL do usuário', 'HIGH')
        else:
            for suf, s in SINK_SUFFIX.items():
                if name.endswith(suf):
                    spec = s
                    break
        if not spec:
            return
        # yaml.load só é perigoso sem SafeLoader
        if name == 'yaml.load' and any(k.arg == 'Loader' and 'Safe' in _unparse(k.value) for k in node.keywords):
            return
        # subprocess com shell=True é tratado separadamente (abaixo)
        args = list(node.args) + [k.value for k in node.keywords if k.arg in (None, 'url', 'filename', 'path', 'query', 'sql', 'command', 'cmd')]
        checked = node.args[:3] if node.args else []
        src = None
        for arg in (checked or args):
            src = self._expr_source(arg)
            if src:
                break
        if src:
            self.flows.append(Flow(self.path, node.lineno, spec[0], spec[1], spec[2], spec[3], src[0], src[1],
                                   _tainted_var(node, self.tainted), self.func))

    def visit_FunctionDef(self, node):
        pass  # funções aninhadas são analisadas separadamente por analyze()

    visit_AsyncFunctionDef = visit_FunctionDef


def _tainted_var(call, tainted):
    for sub in ast.walk(call):
        if isinstance(sub, ast.Name) and sub.id in tainted:
            return sub.id
    return ''


AUTH_PARAM = ('user', 'current_user', 'auth', 'token', 'session', 'request')


def _route_params(func):
    """Parâmetros de um handler de rota são, em geral, derivados da requisição → fonte."""
    decos = ' '.join(_unparse(d) for d in getattr(func, 'decorator_list', []))
    if not any(h in decos for h in ('route', '.get(', '.post(', '.put(', '.patch(', '.delete(', '.websocket(')):
        return {}
    params = {}
    a = func.args
    for arg in list(a.posonlyargs) + list(a.args) + list(a.kwonlyargs):
        if arg.arg in ('self', 'cls') or arg.arg == 'request':
            continue
        params[arg.arg] = (func.lineno, 'parâmetro de rota')
    return params


def analyze(path: str, text: str, tree=None) -> list[dict]:
    """Retorna os fluxos (fonte→sink) encontrados no arquivo Python."""
    if tree is None:
        try:
            tree = ast.parse(text)
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            return []
    flows: list[Flow] = []
    funcs = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
    # Escopo de módulo (código fora de funções) é analisado com um visitante próprio.
    module_scope = _FunctionTaint(path, '<module>', {})
    for stmt in tree.body:
        if not isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            module_scope.visit(stmt)
    flows.extend(module_scope.flows)
    for func in funcs:
        v = _FunctionTaint(path, func.name, _route_params(func))
        for stmt in func.body:
            v.visit(stmt)
        flows.extend(v.flows)
    # Deduplica por (linha do sink, tipo).
    seen, out = set(), []
    for fl in flows:
        key = (fl.sink_line, fl.sink)
        if key not in seen:
            seen.add(key)
            out.append(fl.to_dict())
    return out
