"""Inventário de dependências a partir de manifestos (sem instalar nada) e SBOM CycloneDX.

Somente leitura de arquivos texto: nenhum gerenciador de pacotes é executado.
Versões sem fixação (intervalos) são registradas como ``pinned=False`` e não são
consultadas em bases de vulnerabilidade, para evitar associações incorretas.
"""
import json
import re
from pathlib import PurePosixPath
from urllib.parse import quote

try:
    import tomllib
except ModuleNotFoundError:  # Python < 3.11
    tomllib = None

REQ_LINE = re.compile(r'^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(==|===|>=|<=|~=|!=|>|<)?\s*([A-Za-z0-9.*+!_-]+)?')
EXACT = re.compile(r'^\d+(?:\.\d+)*(?:[-+.]?[A-Za-z0-9.]+)?$')


def _norm_py(name):
    return re.sub(r'[-_.]+', '-', name).lower()


def purl(ecosystem, name, version):
    kind = {'PyPI': 'pypi', 'npm': 'npm', 'Go': 'golang', 'crates.io': 'cargo', 'Maven': 'maven', 'Packagist': 'composer', 'RubyGems': 'gem'}.get(ecosystem, 'generic')
    if kind == 'maven' and ':' in name:
        group, artifact = name.split(':', 1)
        base = f'pkg:maven/{quote(group)}/{quote(artifact)}'
    elif kind == 'npm' and name.startswith('@'):
        scope, pkg = name[1:].split('/', 1) if '/' in name else (name[1:], '')
        base = f'pkg:npm/%40{quote(scope)}/{quote(pkg)}'
    else:
        base = f'pkg:{kind}/{quote(_norm_py(name) if kind == "pypi" else name, safe="/")}'
    return base + (f'@{quote(version)}' if version else '')


def _comp(name, version, ecosystem, manifest, line=0, direct=True, dev=False, pinned=None, license_=None, scope=''):
    version = (version or '').strip()
    if pinned is None:
        pinned = bool(version and EXACT.match(version))
    return {'name': name, 'version': version, 'ecosystem': ecosystem, 'manifest': manifest, 'line': line, 'direct': direct, 'dev': dev,
            'pinned': pinned, 'license': license_ or '', 'purl': purl(ecosystem, name, version if pinned else ''), 'scope': scope}


def parse_requirements(path, text):
    out = []
    dev = 'dev' in PurePosixPath(path).name or 'test' in PurePosixPath(path).name
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.split('#', 1)[0].strip()
        if not line or line.startswith(('-', 'git+', 'http:', 'https:', 'file:')) or '@' in line.split(';')[0] and '://' in line:
            continue
        m = REQ_LINE.match(line.split(';')[0])
        if not m:
            continue
        name, op, ver = m.groups()
        exact = op in ('==', '===') and ver and '*' not in ver
        out.append(_comp(name, ver if exact else (f'{op}{ver}' if op else ''), 'PyPI', path, i, True, dev, pinned=bool(exact)))
    return out


def parse_pyproject(path, text):
    if tomllib is None:
        return []
    try:
        data = tomllib.loads(text)
    except (ValueError, TypeError):
        return []
    out = []
    for spec in (data.get('project', {}).get('dependencies') or []):
        out.extend(parse_requirements(path, spec))
    for group, specs in (data.get('project', {}).get('optional-dependencies') or {}).items():
        for c in sum((parse_requirements(path, s) for s in specs), []):
            c['dev'] = True; out.append(c)
    poetry = data.get('tool', {}).get('poetry', {})
    for section, dev in (('dependencies', False), ('dev-dependencies', True)):
        for name, spec in (poetry.get(section) or {}).items():
            if name.lower() == 'python':
                continue
            ver = spec if isinstance(spec, str) else (spec.get('version', '') if isinstance(spec, dict) else '')
            out.append(_comp(name, ver, 'PyPI', path, 0, True, dev, pinned=bool(EXACT.match(ver or ''))))
    for c in out:
        c['line'] = 0
    return out


def parse_lock_toml(path, text, ecosystem):
    if tomllib is None:
        return []
    try:
        data = tomllib.loads(text)
    except (ValueError, TypeError):
        return []
    out = []
    for pkg in data.get('package', []) or []:
        if isinstance(pkg, dict) and pkg.get('name') and pkg.get('version'):
            dev = pkg.get('category') == 'dev' or 'dev' in (pkg.get('groups') or [])
            out.append(_comp(pkg['name'], str(pkg['version']), ecosystem, path, 0, False, dev, pinned=True))
    return out


def parse_package_json(path, text):
    try:
        data = json.loads(text)
    except ValueError:
        return []
    out = []
    lines = text.splitlines()
    for section, dev in (('dependencies', False), ('devDependencies', True), ('optionalDependencies', False), ('peerDependencies', False)):
        for name, ver in (data.get(section) or {}).items():
            if not isinstance(ver, str):
                continue
            line = next((i for i, l in enumerate(lines, 1) if f'"{name}"' in l), 0)
            out.append(_comp(name, ver, 'npm', path, line, True, dev, pinned=bool(EXACT.match(ver)), scope=section))
    return out


def parse_package_lock(path, text):
    try:
        data = json.loads(text)
    except ValueError:
        return []
    out = []
    packages = data.get('packages')
    if isinstance(packages, dict):
        root = packages.get('', {}) or {}
        direct = set((root.get('dependencies') or {}).keys()) | set((root.get('devDependencies') or {}).keys())
        for key, info in packages.items():
            if not key or not isinstance(info, dict) or not info.get('version') or info.get('link'):
                continue
            name = info.get('name') or key.split('node_modules/')[-1]
            is_direct = key == f'node_modules/{name}' and name in direct
            out.append(_comp(name, info['version'], 'npm', path, 0, is_direct, bool(info.get('dev')), pinned=True, license_=info.get('license') if isinstance(info.get('license'), str) else ''))
    elif isinstance(data.get('dependencies'), dict):  # lockfile v1
        def walk(deps, depth):
            for name, info in deps.items():
                if isinstance(info, dict) and info.get('version'):
                    out.append(_comp(name, info['version'], 'npm', path, 0, depth == 0, bool(info.get('dev')), pinned=True))
                    walk(info.get('dependencies') or {}, depth + 1)
        walk(data['dependencies'], 0)
    return out


def parse_go_mod(path, text):
    out = []
    block = False
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.split('//')[0].strip()
        if line.startswith('require ('):
            block = True; continue
        if block and line == ')':
            block = False; continue
        m = re.match(r'^(?:require\s+)?(\S+)\s+(v\S+)$', line) if (block or line.startswith('require ')) else None
        if m:
            out.append(_comp(m.group(1), m.group(2), 'Go', path, i, 'indirect' not in raw, False, pinned=True))
    return out


def parse_pom(path, text):
    out = []
    for m in re.finditer(r'<dependency>(.*?)</dependency>', text, re.S):
        block = m.group(1)
        g = re.search(r'<groupId>([^<]+)</groupId>', block); a = re.search(r'<artifactId>([^<]+)</artifactId>', block)
        v = re.search(r'<version>([^<]+)</version>', block); s = re.search(r'<scope>([^<]+)</scope>', block)
        if g and a:
            ver = v.group(1).strip() if v else ''
            line = text[:m.start()].count('\n') + 1
            out.append(_comp(f'{g.group(1).strip()}:{a.group(1).strip()}', ver, 'Maven', path, line, True, (s and s.group(1).strip() == 'test') or False,
                             pinned=bool(ver and '${' not in ver and EXACT.match(ver))))
    return out


def parse_composer_lock(path, text):
    try:
        data = json.loads(text)
    except ValueError:
        return []
    out = []
    for section, dev in (('packages', False), ('packages-dev', True)):
        for p in data.get(section) or []:
            if isinstance(p, dict) and p.get('name') and p.get('version'):
                lic = p.get('license'); lic = lic[0] if isinstance(lic, list) and lic else ''
                out.append(_comp(p['name'], str(p['version']).lstrip('v'), 'Packagist', path, 0, False, dev, pinned=True, license_=lic))
    return out


def parse_gemfile_lock(path, text):
    out = []
    in_specs = False
    for i, line in enumerate(text.splitlines(), 1):
        if line.strip() == 'specs:':
            in_specs = True; continue
        if in_specs and not line.startswith('    '):
            in_specs = False
        m = re.match(r'^    ([A-Za-z0-9_.-]+) \(([^)]+)\)$', line) if in_specs else None
        if m:
            out.append(_comp(m.group(1), m.group(2), 'RubyGems', path, i, False, False, pinned=True))
    return out


PARSERS = {
    'package.json': parse_package_json, 'package-lock.json': parse_package_lock, 'go.mod': parse_go_mod, 'pom.xml': parse_pom,
    'composer.lock': parse_composer_lock, 'Gemfile.lock': parse_gemfile_lock, 'pyproject.toml': parse_pyproject,
    'poetry.lock': lambda p, t: parse_lock_toml(p, t, 'PyPI'), 'uv.lock': lambda p, t: parse_lock_toml(p, t, 'PyPI'),
    'Cargo.lock': lambda p, t: parse_lock_toml(p, t, 'crates.io'),
}


def inventory(files):
    """Recebe SourceFile[]; retorna componentes deduplicados (lockfiles prevalecem sobre manifestos)."""
    found = []
    parsed = []
    for sf in files:
        name = PurePosixPath(sf.path).name
        parser = PARSERS.get(name)
        if parser is None and re.match(r'^requirements.*\.txt$', name):
            parser = parse_requirements
        if parser:
            try:
                comps = parser(sf.path, sf.text)
            except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
                comps = []
            parsed.append({'file': sf.path, 'type': name, 'components': len(comps)})
            found.extend(comps)
    merged = {}
    for c in found:
        key = (c['ecosystem'], c['name'].lower() if c['ecosystem'] != 'PyPI' else _norm_py(c['name']), c['version'] if c['pinned'] else '*', PurePosixPath(c['manifest']).parent.as_posix())
        prev = merged.get(key)
        if prev is None:
            merged[key] = c
        else:
            prev['direct'] = prev['direct'] or c['direct']
            prev['license'] = prev['license'] or c['license']
    # Remove entradas não fixadas quando o lockfile do mesmo diretório fixa a versão.
    pinned_names = {(k[0], k[1], k[3]) for k, v in merged.items() if v['pinned']}
    comps = [v for k, v in merged.items() if v['pinned'] or (k[0], k[1], k[3]) not in pinned_names]
    for c in comps:
        if not c['pinned']:
            # Declarado com intervalo: a versão efetiva depende de resolução, não verificada.
            c['note'] = 'Versão não fixada; vulnerabilidades não consultadas.'
    comps.sort(key=lambda c: (not c['direct'], c['ecosystem'], c['name'].lower()))
    stats = {
        'total': len(comps), 'direct': sum(c['direct'] for c in comps), 'transitive': sum(not c['direct'] for c in comps),
        'pinned': sum(c['pinned'] for c in comps), 'unpinned': sum(not c['pinned'] for c in comps),
        'with_license': sum(bool(c['license']) for c in comps),
        'ecosystems': sorted({c['ecosystem'] for c in comps}),
    }
    return {'components': comps, 'manifests': parsed, 'stats': stats}


def cyclonedx(dependencies, meta):
    """SBOM CycloneDX 1.5 (JSON) a partir do inventário estático."""
    components = []
    for c in dependencies.get('components', []):
        item = {'type': 'library', 'name': c['name'], 'bom-ref': c['purl'] + f'#{c["manifest"]}', 'scope': 'optional' if c.get('dev') else 'required',
                'properties': [{'name': 'cis:manifest', 'value': c['manifest']}, {'name': 'cis:direct', 'value': str(c['direct']).lower()},
                               {'name': 'cis:pinned', 'value': str(c['pinned']).lower()}]}
        if c['pinned']:
            item['version'] = c['version']
            item['purl'] = c['purl']
        if c.get('license'):
            item['licenses'] = [{'license': {'id' if re.fullmatch(r'[A-Za-z0-9.\-+]+', c['license']) else 'name': c['license']}}]
        components.append(item)
    vulns = []
    for v in dependencies.get('vulnerabilities', []):
        vulns.append({'id': v['id'], 'source': {'name': 'OSV', 'url': f'https://osv.dev/vulnerability/{v["id"]}'},
                      'ratings': [{'severity': v.get('severity', 'unknown').lower()}], 'description': v.get('summary', '')[:500],
                      'affects': [{'ref': v['purl_ref']}] if v.get('purl_ref') else []})
    bom = {'bomFormat': 'CycloneDX', 'specVersion': '1.5', 'version': 1,
           'metadata': {'timestamp': meta.get('timestamp'), 'tools': {'components': [{'type': 'application', 'name': 'CIS — Code Inspector Security', 'version': meta.get('version')}]},
                        'component': {'type': 'application', 'name': meta.get('name', 'projeto-auditado'), 'version': meta.get('commit') or 'snapshot'}},
           'components': components}
    if vulns:
        bom['vulnerabilities'] = vulns
    return bom
