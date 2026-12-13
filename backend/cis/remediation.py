"""Remediation Advisor: propostas de patch revisáveis com reinspeção.

As propostas são geradas por transformações determinísticas em uma cópia do
arquivo retido no snapshot. Nada é aplicado ao repositório auditado: o CIS só
exporta o patch após aprovação humana. A reinspeção reexecuta as regras do CIS
sobre o arquivo modificado (em memória) para verificar se o achado desaparece e
se novos achados surgem.
"""
import difflib
import re
from pathlib import PurePosixPath

from .scanners import findings_for, secret_lines


def _ensure_import_os(lines):
    if any(re.match(r'^\s*import\s+os\b|^\s*from\s+os\s+import', l) for l in lines):
        return lines, 0
    # Insere após shebang, docstring do módulo e imports __future__ (que devem permanecer no topo).
    idx = 0
    try:
        import ast
        tree = ast.parse('\n'.join(lines))
        for node in tree.body:
            is_doc = isinstance(node, ast.Expr) and isinstance(getattr(node, 'value', None), ast.Constant) and isinstance(node.value.value, str) and node is tree.body[0]
            is_future = isinstance(node, ast.ImportFrom) and node.module == '__future__'
            if is_doc or is_future:
                idx = node.end_lineno
            else:
                break
    except (SyntaxError, ValueError):
        idx = 1 if lines and lines[0].startswith('#!') else 0
    return lines[:idx] + ['import os'] + lines[idx:], 1


def _sub(pattern, repl):
    def apply(line, path, lines, n):
        new = re.sub(pattern, repl, line)
        return (new, None) if new != line else (None, None)
    return apply


def _secret(line, path, lines, n):
    suffix = PurePosixPath(path).suffix
    m = re.match(r'''^(\s*)([A-Za-z_][A-Za-z0-9_]*)\s*(:\s*[\w\[\], ]+)?=\s*(['"]).*\4\s*(#.*)?$''', line)
    if suffix == '.py' and m:
        env = m.group(2).upper()
        return f'{m.group(1)}{m.group(2)} = os.environ["{env}"]  # definido fora do código (gestor de segredos)', 'import_os'
    m = re.match(r'''^(\s*)(const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(['"`]).*\4\s*;?\s*$''', line)
    if suffix in {'.js', '.ts', '.jsx', '.tsx', '.mjs', '.cjs'} and m:
        env = re.sub(r'(?<!^)(?=[A-Z])', '_', m.group(3)).upper()
        return f'{m.group(1)}{m.group(2)} {m.group(3)} = process.env.{env};', None
    return None, None


def _cors(line, path, lines, n):
    if not path.endswith('.py'):
        return None, None
    new = re.sub(r'''allow_origins\s*=\s*\[\s*['"]\*['"]\s*\]''', 'allow_origins=[o for o in os.environ.get("ALLOWED_ORIGINS", "").split(",") if o]', line)
    return (new, 'import_os') if new != line else (None, None)


def _docker_user(line, path, lines, n):
    return None, 'docker_user'


TRANSFORMS = {
    'CIS-TLS-001': (_sub(r'verify\s*=\s*False', 'verify=True'), 'Reativa a validação de certificados TLS.', 'Conexões com certificados inválidos passarão a falhar; configure a CA correta se necessário.'),
    'CIS-PY-005': (_sub(r'\byaml\.load(_all)?\s*\(', lambda m: f'yaml.safe_load{m.group(1) or ""}('), 'Substitui yaml.load por yaml.safe_load.', 'Objetos Python arbitrários deixam de ser construídos; YAML com tags customizadas falhará.'),
    'CIS-API-002': (_sub(r'debug\s*=\s*True|^(\s*)DEBUG\s*=\s*True', lambda m: f'{m.group(1)}DEBUG = False' if m.group(0).lstrip().startswith('DEBUG') else 'debug=False'), 'Desativa o modo debug.', 'Mensagens de erro detalhadas deixam de ser exibidas; use logs.'),
    'CIS-AUTH-002': (_sub(r'(SESSION_COOKIE_(?:SECURE|HTTPONLY)\s*=\s*)False|((?:httpOnly|secure)\s*:\s*)false', lambda m: (m.group(1) + 'True') if m.group(1) else (m.group(2) + 'true')), 'Ativa atributos de segurança do cookie.', 'Cookies Secure exigem HTTPS também em ambientes de teste.'),
    'CIS-CRY-001': (_sub(r'hashlib\.(?:md5|sha1)\s*\(|createHash\s*\(\s*([\'"])(?:md5|sha1)\1', lambda m: 'hashlib.sha256(' if m.group(0).startswith('hashlib') else f'createHash({m.group(1)}sha256{m.group(1)}'), 'Substitui MD5/SHA-1 por SHA-256.', 'Hashes previamente armazenados deixam de corresponder; planeje migração. Para senhas use Argon2id/bcrypt.'),
    'CIS-SEC-001': (_secret, 'Move a credencial para variável de ambiente.', 'A aplicação exigirá a variável definida em tempo de execução. Revogue e rotacione a credencial exposta — a remoção do código não invalida cópias existentes.'),
    'CIS-API-001': (_cors, 'Restringe CORS a origens configuradas em ALLOWED_ORIGINS.', 'Clientes de origens não listadas deixam de acessar a API.'),
    'CIS-IAC-002': (_docker_user, 'Executa o container com usuário não-root (UID 10001).', 'Arquivos e portas privilegiadas (<1024) podem exigir ajustes de permissão.'),
}
TESTS = {
    'CIS-TLS-001': 'Teste de integração contra servidor com certificado autoassinado deve falhar.',
    'CIS-PY-005': 'Carregar YAML com tag !!python/object deve lançar erro.',
    'CIS-API-002': 'Requisição que gera erro não deve retornar stack trace.',
    'CIS-AUTH-002': 'Inspecionar Set-Cookie: deve conter Secure e HttpOnly.',
    'CIS-CRY-001': 'Comparar hash calculado com vetor de teste SHA-256 conhecido.',
    'CIS-SEC-001': 'Aplicação inicia com a variável definida e falha de forma controlada sem ela; varredura de segredos sem ocorrências.',
    'CIS-API-001': 'Requisição com Origin não autorizada não recebe Access-Control-Allow-Origin.',
    'CIS-IAC-002': 'docker run --rm imagem id -u deve retornar 10001.',
}


def supports(rule: str) -> bool:
    return rule in TRANSFORMS


def propose(finding: dict, text: str):
    rule = finding['rule']
    if rule not in TRANSFORMS:
        return None
    transform, rationale, impact = TRANSFORMS[rule]
    lines = text.splitlines()
    n = finding['line']
    if not 1 <= n <= len(lines):
        return None
    new_lines = list(lines)
    new_line, action = transform(lines[n - 1], finding['file'], lines, n)
    if action == 'docker_user':
        idx = next((i for i in range(len(lines) - 1, -1, -1) if re.match(r'(?i)^\s*(CMD|ENTRYPOINT)\b', lines[i])), len(lines))
        new_lines = lines[:idx] + ['USER 10001:10001'] + lines[idx:]
    elif new_line is None:
        return None
    else:
        new_lines[n - 1] = new_line
        if action == 'import_os':
            new_lines, _ = _ensure_import_os(new_lines)
    new_text = '\n'.join(new_lines) + ('\n' if text.endswith('\n') else '')
    diff = list(difflib.unified_diff(text.splitlines(), new_text.splitlines(), f'a/{finding["file"]}', f'b/{finding["file"]}', lineterm='', n=3))
    masked = []
    for d in diff:
        body = d[1:] if d[:1] in {' ', '+', '-'} and not d.startswith(('---', '+++')) else None
        if body is not None and (secret_lines(finding['file'], body) or (rule == 'CIS-SEC-001' and d.startswith('-'))):
            masked.append(d[0] + '[linha com credencial mascarada pelo CIS]')
        else:
            masked.append(d)
    return {'patch': '\n'.join(masked) + '\n', 'new_text': new_text, 'rationale': rationale, 'impact': impact, 'tests': TESTS.get(rule, '')}


def reinspect(finding: dict, new_text: str, old_text: str):
    """Reexecuta as regras CIS no arquivo corrigido e compara com o original."""
    before = [f.to_dict() for f in findings_for(finding['file'], old_text)]
    after = [f.to_dict() for f in findings_for(finding['file'], new_text)]
    shift = len(new_text.splitlines()) - len(old_text.splitlines())
    persists = any(f['rule'] == finding['rule'] and abs(f['line'] - finding['line']) <= max(1, abs(shift)) for f in after)
    old_keys = {(f['rule'], f['title']) for f in before}
    introduced = [{'rule': f['rule'], 'title': f['title'], 'line': f['line'], 'severity': f['severity']} for f in after if (f['rule'], f['title']) not in old_keys]
    return {'resolved': not persists, 'findings_before': len(before), 'findings_after': len(after), 'introduced': introduced,
            'engine': 'cis-static', 'note': 'Reinspeção limitada às regras determinísticas do CIS sobre o arquivo alterado.'}
