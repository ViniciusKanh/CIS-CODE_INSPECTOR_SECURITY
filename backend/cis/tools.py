"""Adaptadores de scanners externos.

Cada adaptador implementa: detecção de disponibilidade e versão, comando de
execução (lista de argumentos, sem shell), timeout, limite de saída, ambiente
mínimo e normalização para o contrato ``Finding``. Ferramentas ausentes são
reportadas como indisponíveis — nunca há resultados simulados.

Isolamento (melhor esforço no modo local):
- processo filho do worker (que já possui limites de memória/CPU em POSIX);
- ambiente sem variáveis do usuário; HOME/TMP em diretório descartável;
- ferramentas sem necessidade de rede recebem proxy inválido (bloqueio best-effort);
- arquivos de configuração das ferramentas presentes no alvo são neutralizados antes
  da execução (evita que o repositório desative regras ou redirecione registros).
Isolamento forte requer o worker em container sem rede (ver docker-compose.yml).
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from . import config
from .masking import mask_text
from .models import Finding

# Configurações que o alvo poderia usar para manipular as ferramentas.
NEUTRALIZE = {'.gitleaks.toml', '.gitleaksignore', '.semgrepignore', '.semgrep.yml', '.semgrep', '.bandit', '.checkov.yaml', '.checkov.yml',
              'trivy.yaml', '.trivyignore', '.trivyignore.yaml', 'osv-scanner.toml', '.npmrc', '.yarnrc', '.yarnrc.yml', 'pip.conf', 'pip.ini', '.pypirc'}
SAFE_PATH = os.pathsep.join(p for p in os.environ.get('PATH', '').split(os.pathsep) if p)


def search_path() -> str:
    """PATH usado para localizar e executar scanners.

    Ordem: tools/bin do CIS (binários verificados por hash) → diretório do interpretador do CIS
    (onde o pip instala bandit/semgrep/pip-audit/checkov, mesmo sem ativar o venv — caso comum no
    Windows ao rodar ``.venv\\Scripts\\python.exe -m uvicorn``) → PATH do sistema.
    """
    extra = [str(d) for d in config.TOOLS_DIRS]
    if config.INCLUDE_INTERPRETER_DIR:
        extra.append(str(Path(sys.executable).parent))
    seen, parts = set(), []
    for p in extra + SAFE_PATH.split(os.pathsep):
        if p and p not in seen:
            seen.add(p); parts.append(p)
    return os.pathsep.join(parts)


@dataclass
class ToolResult:
    tool: str
    status: str  # completed | failed | unavailable | skipped | timeout
    version: str = ''
    findings: list = field(default_factory=list)
    errors: list = field(default_factory=list)
    duration: float = 0.0
    command: str = ''
    coverage: dict = field(default_factory=dict)
    extra: dict = field(default_factory=dict)

    def summary(self):
        return {'tool': self.tool, 'status': self.status, 'version': self.version, 'findings': len(self.findings), 'errors': self.errors[:10],
                'duration': round(self.duration, 2), 'command': self.command, 'coverage': self.coverage}


def neutralize_configs(root: Path):
    removed = []
    for path in root.rglob('*'):
        if path.name in NEUTRALIZE and (path.is_file() or path.is_dir()) and not path.is_symlink():
            rel = path.relative_to(root).as_posix()
            if path.is_dir():
                shutil.rmtree(path, ignore_errors=True)
            else:
                path.unlink(missing_ok=True)
            removed.append(rel)
    return removed


def safe_env(workdir: Path, network: bool):
    env = {'PATH': search_path(), 'HOME': str(workdir), 'TMPDIR': str(workdir), 'TEMP': str(workdir), 'TMP': str(workdir), 'LANG': 'C.UTF-8',
           'SEMGREP_SEND_METRICS': 'off', 'SEMGREP_ENABLE_VERSION_CHECK': '0', 'NO_COLOR': '1', 'CI': '1', 'PYTHONDONTWRITEBYTECODE': '1'}
    for key in ('SYSTEMROOT', 'SystemRoot', 'COMSPEC', 'PATHEXT', 'USERPROFILE', 'APPDATA', 'LOCALAPPDATA'):  # necessários no Windows
        if key in os.environ:
            env[key] = os.environ[key] if key not in {'USERPROFILE', 'APPDATA', 'LOCALAPPDATA'} else str(workdir)
    if network:
        for key in ('HTTPS_PROXY', 'HTTP_PROXY', 'NO_PROXY', 'https_proxy', 'http_proxy', 'no_proxy', 'SSL_CERT_FILE', 'REQUESTS_CA_BUNDLE', 'NODE_EXTRA_CA_CERTS'):
            if key in os.environ:
                env[key] = os.environ[key]
    else:
        env.update({'HTTP_PROXY': 'http://127.0.0.1:9', 'HTTPS_PROXY': 'http://127.0.0.1:9', 'http_proxy': 'http://127.0.0.1:9', 'https_proxy': 'http://127.0.0.1:9', 'NO_PROXY': ''})
    return env


def run_command(args, cwd: Path, workdir: Path, timeout: int, network: bool, stdout_file: Path | None = None):
    """Executa sem shell. Retorna (returncode, stdout_text, stderr_text). Lança TimeoutError."""
    out_path = stdout_file or (workdir / f'out-{time.time_ns()}.txt')
    err_path = workdir / f'err-{time.time_ns()}.txt'
    with out_path.open('wb') as out, err_path.open('wb') as err:
        try:
            proc = subprocess.run(args, cwd=cwd, env=safe_env(workdir, network), stdin=subprocess.DEVNULL, stdout=out, stderr=err, timeout=timeout, shell=False)
        except subprocess.TimeoutExpired as exc:
            raise TimeoutError('timeout') from exc
    if out_path.stat().st_size > config.TOOL_OUTPUT_LIMIT:
        raise ValueError('Saída da ferramenta acima do limite.')
    stdout = out_path.read_text(encoding='utf-8', errors='replace')
    stderr = err_path.read_text(encoding='utf-8', errors='replace')[-4000:]
    return proc.returncode, stdout, mask_text(stderr)


def _rel(path: str, root: Path):
    """Normaliza caminho reportado pela ferramenta para relativo ao alvo; rejeita fora do escopo."""
    if not path:
        return None
    p = path.replace('\\', '/')
    root_s = root.as_posix().rstrip('/') + '/'
    if p.startswith(root_s):
        p = p[len(root_s):]
    while p.startswith('./'):
        p = p[2:]
    p = p.lstrip('/')
    parts = PurePosixPath(p).parts
    if not parts or '..' in parts or ':' in parts[0]:
        return None
    return PurePosixPath(*parts).as_posix()


def _cwe(value):
    if isinstance(value, list):
        value = value[0] if value else ''
    if isinstance(value, dict):
        value = value.get('id', '')
    m = re.search(r'CWE-?(\d+)', str(value), re.I)
    if m:
        return f'CWE-{m.group(1)}'
    return f'CWE-{value}' if isinstance(value, int) or str(value).isdigit() else ''


def _clip(text, n=300):
    return mask_text(str(text or ''))[:n]


SEV_MAP = {'CRITICAL': 'CRITICAL', 'HIGH': 'HIGH', 'ERROR': 'HIGH', 'MEDIUM': 'MEDIUM', 'MODERATE': 'MEDIUM', 'WARNING': 'MEDIUM', 'LOW': 'LOW', 'INFO': 'INFO', 'UNKNOWN': 'MEDIUM', 'NOTE': 'LOW'}


class Adapter:
    name = ''
    binaries: tuple = ()
    version_args: tuple = ('--version',)
    license = ''
    homepage = ''
    network = False
    kind = 'SAST'
    agent = 'Static Code Inspector'
    description = ''
    integrated = True

    def detect(self):
        for b in self.binaries:
            path = shutil.which(b, path=search_path())
            if path:
                version = ''
                try:
                    env = {'PATH': search_path(), 'HOME': os.environ.get('HOME', ''), 'SystemRoot': os.environ.get('SystemRoot', ''),
                           'SEMGREP_ENABLE_VERSION_CHECK': '0', 'SEMGREP_SEND_METRICS': 'off', 'NO_COLOR': '1'}
                    proc = subprocess.run([path, *self.version_args], capture_output=True, text=True, timeout=30, env=env, stdin=subprocess.DEVNULL)
                    m = re.search(r'\d+\.\d+(?:\.\d+)?', proc.stdout + proc.stderr)
                    version = m.group(0) if m else (proc.stdout or proc.stderr).strip()[:40]
                except (OSError, subprocess.SubprocessError):
                    version = 'desconhecida'
                return {'available': True, 'path': path, 'version': version}
        return {'available': False, 'path': None, 'version': None}

    install = ''  # comando sugerido para provisionar a ferramenta

    def info(self):
        d = self.detect()
        return {'name': self.name, 'kind': self.kind, 'license': self.license, 'homepage': self.homepage, 'network': self.network, 'agent': self.agent,
                'description': self.description, 'integrated': self.integrated, 'install': self.install, **d}

    def applicable(self, root: Path, inventory: dict) -> str | None:
        """Retorna motivo de não aplicabilidade, ou None se aplicável."""
        return None

    def command(self, exe: str, root: Path, workdir: Path, version: str) -> list:
        raise NotImplementedError

    def normalize(self, data, root: Path) -> list:
        raise NotImplementedError

    def parse(self, stdout: str, workdir: Path):
        return json.loads(stdout) if stdout.strip() else {}

    def run(self, root: Path, workdir: Path, inventory: dict, allow_network: bool, timeout: int) -> ToolResult:
        d = self.detect()
        if not self.integrated:
            return ToolResult(self.name, 'skipped', d.get('version') or '', errors=['Integração não implementada nesta versão (ver docs/INTEGRATIONS.md).'])
        if not d['available']:
            return ToolResult(self.name, 'unavailable', errors=['Ferramenta não instalada ou fora do PATH.' + (f' Para instalar: {self.install}' if self.install else '')])
        if self.network and not allow_network:
            return ToolResult(self.name, 'skipped', d['version'], errors=['Requer acesso à rede; habilite "Permitir rede" nas configurações de privacidade e na auditoria.'])
        reason = self.applicable(root, inventory)
        if reason:
            return ToolResult(self.name, 'skipped', d['version'], errors=[reason])
        workdir.mkdir(parents=True, exist_ok=True)
        args = self.command(d['path'], root, workdir, d['version'])
        shown = ' '.join([Path(args[0]).name] + [a if not a.startswith(str(workdir)) and not a.startswith(str(root)) else '<tmp>' for a in args[1:]])
        start = time.monotonic()
        try:
            code, stdout, stderr = run_command(args, self.cwd(root, workdir), workdir, timeout, self.network)
        except TimeoutError:
            return ToolResult(self.name, 'timeout', d['version'], errors=[f'Tempo limite de {timeout}s excedido.'], duration=time.monotonic() - start, command=shown)
        except (OSError, ValueError) as exc:
            return ToolResult(self.name, 'failed', d['version'], errors=[f'{type(exc).__name__}: {mask_text(str(exc))[:300]}'], duration=time.monotonic() - start, command=shown)
        duration = time.monotonic() - start
        try:
            data = self.parse(stdout, workdir)
            findings = self.normalize(data, root)
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            return ToolResult(self.name, 'failed', d['version'], errors=[f'Saída não interpretável ({type(exc).__name__}); código {code}.', stderr[-500:]], duration=duration, command=shown)
        errors = [stderr[-500:]] if code not in self.ok_codes() and stderr else []
        status = 'completed' if code in self.ok_codes() else 'failed'
        return ToolResult(self.name, status, d['version'], findings=findings, errors=errors, duration=duration, command=shown, coverage=self.coverage(data))

    def cwd(self, root, workdir):
        return root

    def ok_codes(self):
        return {0, 1}

    def coverage(self, data):
        return {}


class Semgrep(Adapter):
    install = 'python scripts/install_tools.py --only semgrep'
    name = 'semgrep'; binaries = ('semgrep',); license = 'LGPL-2.1 (CLI); regras com licenças próprias'; homepage = 'https://semgrep.dev'
    kind = 'SAST'; description = 'Análise estática multilinguagem baseada em padrões. Usa as regras locais do CIS (rules/); registry somente com rede habilitada.'

    def command(self, exe, root, workdir, version):
        rules = str(config.RULES_DIR / 'semgrep.yml')
        return [exe, 'scan', '--config', rules, '--json', '--metrics=off', '--disable-version-check', '--timeout', '30', '--max-target-bytes', str(config.MAX_FILE), '--no-git-ignore', '.']

    def coverage(self, data):
        paths = data.get('paths') or {}
        return {'scanned': len(paths.get('scanned') or []), 'errors': len(data.get('errors') or [])}

    def normalize(self, data, root):
        out = []
        for r in (data.get('results') or [])[:config.MAX_FINDINGS]:
            path = _rel(r.get('path', ''), root); extra = r.get('extra') or {}; meta = extra.get('metadata') or {}
            line = (r.get('start') or {}).get('line')
            if not path or not isinstance(line, int) or line < 1:
                continue
            rid = re.sub(r'[^A-Za-z0-9._-]', '_', str(r.get('check_id', 'regra')).split('.')[-1])[-120:]  # remove prefixo do caminho das regras
            out.append(Finding(f'SEMGREP-{rid}', _clip(extra.get('message') or rid, 160), SEV_MAP.get(str(extra.get('severity', '')).upper(), 'MEDIUM'), 'Código', path, line,
                               _cwe(meta.get('cwe')) or 'Não informado', 'Correspondência de padrão reportada pelo Semgrep (trecho omitido).',
                               _clip(meta.get('fix') or 'Revise a regra e o contexto do arquivo.', 400), str(meta.get('confidence', 'MEDIUM')).upper() if str(meta.get('confidence', '')).upper() in {'HIGH', 'MEDIUM', 'LOW'} else 'MEDIUM',
                               'semgrep', end_line=(r.get('end') or {}).get('line') or line, agent='Static Code Inspector',
                               references=tuple(str(x)[:200] for x in (meta.get('references') or [])[:3])).to_dict())
        return out


class Bandit(Adapter):
    install = 'python scripts/install_tools.py --only bandit'
    name = 'bandit'; binaries = ('bandit',); license = 'Apache-2.0'; homepage = 'https://bandit.readthedocs.io'
    kind = 'SAST (Python)'; description = 'Analisador de segurança específico para Python, baseado em AST.'

    def applicable(self, root, inventory):
        return None if (inventory.get('languages') or {}).get('Python') else 'Nenhum arquivo Python no escopo.'

    def command(self, exe, root, workdir, version):
        return [exe, '-r', '.', '-f', 'json', '-q', '-x', './node_modules,./.venv,./venv,./tests', '--exit-zero']

    def coverage(self, data):
        totals = (data.get('metrics') or {}).get('_totals') or {}
        return {'loc': totals.get('loc'), 'errors': len(data.get('errors') or [])}

    def normalize(self, data, root):
        out = []
        for r in (data.get('results') or [])[:config.MAX_FINDINGS]:
            path = _rel(r.get('filename', ''), root); line = r.get('line_number')
            if not path or not isinstance(line, int):
                continue
            tid = re.sub(r'[^A-Za-z0-9]', '', str(r.get('test_id', '')))[:10]
            out.append(Finding(f'BANDIT-{tid}', _clip(r.get('issue_text'), 160), SEV_MAP.get(str(r.get('issue_severity', '')).upper(), 'MEDIUM'), 'Código', path, line,
                               _cwe(r.get('issue_cwe')) or 'Não informado', f'Teste Bandit {tid} ({_clip(r.get("test_name"), 60)}).',
                               'Revise o uso apontado e aplique a alternativa segura recomendada pela documentação do Bandit.',
                               SEV_MAP.get(str(r.get('issue_confidence', '')).upper(), 'MEDIUM') if str(r.get('issue_confidence', '')).upper() in {'HIGH', 'MEDIUM', 'LOW'} else 'MEDIUM',
                               'bandit', agent='Static Code Inspector', references=(_clip(r.get('more_info'), 200),) if r.get('more_info') else ()).to_dict())
        return out


class Gitleaks(Adapter):
    install = 'python scripts/install_tools.py --only gitleaks'
    name = 'gitleaks'; binaries = ('gitleaks',); version_args = ('version',); license = 'MIT'; homepage = 'https://github.com/gitleaks/gitleaks'
    kind = 'Secrets'; agent = 'Secrets Inspector'; description = 'Detecção de segredos com --redact; valores nunca são persistidos pelo CIS.'

    def command(self, exe, root, workdir, version):
        report = str(workdir / 'gitleaks.json')
        major_minor = tuple(int(x) for x in re.findall(r'\d+', version or '0.0')[:2]) or (0, 0)
        base = [exe, 'dir', '.'] if major_minor >= (8, 19) else [exe, 'detect', '--no-git', '--source', '.']
        return base + ['--report-format', 'json', '--report-path', report, '--redact', '--no-banner', '--exit-code', '0']

    def parse(self, stdout, workdir):
        path = workdir / 'gitleaks.json'
        return json.loads(path.read_text(encoding='utf-8')) if path.exists() and path.stat().st_size else []

    def normalize(self, data, root):
        out = []
        for r in (data or [])[:config.MAX_FINDINGS]:
            path = _rel(r.get('File', ''), root); line = r.get('StartLine')
            if not path or not isinstance(line, int):
                continue
            rid = re.sub(r'[^A-Za-z0-9._-]', '_', str(r.get('RuleID', 'secret')))[:80]
            # Secret/Match são ignorados integralmente.
            out.append(Finding(f'GITLEAKS-{rid}', f'Possível segredo: {_clip(r.get("Description") or rid, 120)}', 'HIGH', 'Credenciais', path, line, 'CWE-798',
                               'Valor sensível omitido integralmente (gitleaks --redact).', 'Revogue e rotacione a credencial; remova-a do código e do histórico.',
                               'MEDIUM', 'gitleaks', agent='Secrets Inspector', end_line=r.get('EndLine') or line).to_dict())
        return out


class OSVScanner(Adapter):
    install = 'python scripts/install_tools.py --only osv-scanner'
    name = 'osv-scanner'; binaries = ('osv-scanner',); license = 'Apache-2.0'; homepage = 'https://google.github.io/osv-scanner/'
    kind = 'SCA'; network = True; agent = 'Dependency Inspector'; description = 'Correlaciona lockfiles com a base OSV. Envia nomes/versões de pacotes à API OSV.'

    def applicable(self, root, inventory):
        return None if inventory.get('manifests') else 'Nenhum manifesto de dependências encontrado.'

    def command(self, exe, root, workdir, version):
        major = int((re.findall(r'\d+', version or '1') or ['1'])[0])
        return [exe, 'scan', 'source', '-r', '--format', 'json', '.'] if major >= 2 else [exe, '--format', 'json', '-r', '.']

    def normalize(self, data, root):
        out = []
        for res in data.get('results') or []:
            src = _rel((res.get('source') or {}).get('path', ''), root) or 'manifesto'
            for pkg in res.get('packages') or []:
                p = pkg.get('package') or {}
                for v in pkg.get('vulnerabilities') or []:
                    sev = SEV_MAP.get(str((v.get('database_specific') or {}).get('severity', '')).upper(), 'MEDIUM')
                    aliases = [a for a in v.get('aliases') or [] if str(a).startswith('CVE-')]
                    out.append(Finding(f'OSV-{v.get("id")}', _clip(f'{p.get("name")} {p.get("version")}: {v.get("summary") or v.get("id")}', 180), sev, 'Dependências', src, 1,
                                       'CWE-1395', f'{p.get("ecosystem")} {p.get("name")}@{p.get("version")} listado pelo osv-scanner.', 'Atualize para versão corrigida.',
                                       'HIGH', 'osv-scanner', cve=', '.join(aliases[:3]), agent='Dependency Inspector',
                                       references=(f'https://osv.dev/vulnerability/{v.get("id")}',)).to_dict())
        return out


class Trivy(Adapter):
    install = 'winget install AquaSecurity.Trivy  (ou https://trivy.dev)'
    name = 'trivy'; binaries = ('trivy',); license = 'Apache-2.0'; homepage = 'https://trivy.dev'
    kind = 'SCA/IaC/Secrets'; network = True; agent = 'Infrastructure Inspector'; description = 'Vulnerabilidades, misconfigurações e segredos em sistema de arquivos. Baixa banco de dados (rede).'

    def command(self, exe, root, workdir, version):
        return [exe, 'fs', '--scanners', 'vuln,misconfig,secret', '--format', 'json', '--quiet', '--cache-dir', str(workdir / 'trivy-cache'), '.']

    def normalize(self, data, root):
        out = []
        for res in data.get('Results') or []:
            target = _rel(res.get('Target', ''), root) or 'alvo'
            for v in res.get('Vulnerabilities') or []:
                vid = str(v.get('VulnerabilityID', ''))
                out.append(Finding(f'TRIVY-{vid}', _clip(f'{v.get("PkgName")} {v.get("InstalledVersion")}: {v.get("Title") or vid}', 180), SEV_MAP.get(str(v.get('Severity', '')).upper(), 'MEDIUM'),
                                   'Dependências', target, 1, _cwe(v.get('CweIDs')) or 'CWE-1395', f'Pacote {v.get("PkgName")}@{v.get("InstalledVersion")} reportado pelo Trivy.',
                                   f'Atualize para {v.get("FixedVersion")}.' if v.get('FixedVersion') else 'Sem versão corrigida informada.', 'HIGH', 'trivy',
                                   cve=vid if vid.startswith('CVE-') else '', agent='Dependency Inspector').to_dict())
            for m in res.get('Misconfigurations') or []:
                line = (m.get('CauseMetadata') or {}).get('StartLine') or 1
                out.append(Finding(f'TRIVY-{m.get("ID") or m.get("AVDID")}', _clip(m.get('Title'), 160), SEV_MAP.get(str(m.get('Severity', '')).upper(), 'MEDIUM'), 'Infraestrutura',
                                   target, int(line), 'CWE-16', _clip(m.get('Message'), 300), _clip(m.get('Resolution') or 'Ajuste a configuração.', 300), 'MEDIUM', 'trivy',
                                   agent='Infrastructure Inspector').to_dict())
            for s in res.get('Secrets') or []:
                out.append(Finding(f'TRIVY-{s.get("RuleID")}', f'Possível segredo: {_clip(s.get("Title"), 120)}', 'HIGH', 'Credenciais', target, int(s.get('StartLine') or 1),
                                   'CWE-798', 'Valor sensível omitido.', 'Revogue e rotacione a credencial.', 'MEDIUM', 'trivy', agent='Secrets Inspector').to_dict())
        return out


class Checkov(Adapter):
    install = 'python scripts/install_tools.py --only checkov'
    name = 'checkov'; binaries = ('checkov',); license = 'Apache-2.0'; homepage = 'https://www.checkov.io'
    kind = 'IaC'; agent = 'Infrastructure Inspector'; description = 'Políticas para Terraform, Kubernetes, Dockerfile, CloudFormation e outros.'

    def applicable(self, root, inventory):
        iac = (inventory.get('iac') or [])
        return None if iac else 'Nenhum artefato de infraestrutura como código identificado.'

    def command(self, exe, root, workdir, version):
        return [exe, '-d', '.', '-o', 'json', '--quiet', '--compact', '--skip-download', '--soft-fail']

    def ok_codes(self):
        return {0, 1}

    def normalize(self, data, root):
        reports = data if isinstance(data, list) else [data]
        out = []
        for rep in reports:
            for c in ((rep or {}).get('results') or {}).get('failed_checks') or []:
                path = _rel(c.get('file_path', ''), root)
                rng = c.get('file_line_range') or [1, 1]
                if not path:
                    continue
                out.append(Finding(f'CHECKOV-{c.get("check_id")}', _clip(c.get('check_name'), 160), SEV_MAP.get(str(c.get('severity') or 'MEDIUM').upper(), 'MEDIUM'), 'Infraestrutura',
                                   path, int(rng[0] or 1), 'CWE-16', f'Política {c.get("check_id")} falhou.', 'Ajuste o recurso conforme a política.', 'MEDIUM', 'checkov',
                                   end_line=int(rng[-1] or rng[0] or 1), agent='Infrastructure Inspector', references=(_clip(c.get('guideline'), 200),) if c.get('guideline') else ()).to_dict())
        return out


class NpmAudit(Adapter):
    install = 'instale Node.js (inclui npm)'
    name = 'npm-audit'; binaries = ('npm',); license = 'Artistic-2.0'; homepage = 'https://docs.npmjs.com/cli/commands/npm-audit'
    kind = 'SCA (npm)'; network = True; agent = 'Dependency Inspector'
    description = 'Executado em diretório isolado contendo somente package.json e package-lock.json (sem .npmrc do alvo, sem scripts).'

    def applicable(self, root, inventory):
        return None if (root / 'package-lock.json').is_file() else 'package-lock.json ausente na raiz do projeto.'

    def cwd(self, root, workdir):
        iso = workdir / 'npm-audit'
        iso.mkdir(exist_ok=True)
        for name in ('package.json', 'package-lock.json'):
            if (root / name).is_file():
                shutil.copyfile(root / name, iso / name)
        return iso

    def command(self, exe, root, workdir, version):
        return [exe, 'audit', '--package-lock-only', '--json', '--ignore-scripts', '--registry=https://registry.npmjs.org/']

    def normalize(self, data, root):
        out = []
        for name, v in (data.get('vulnerabilities') or {}).items():
            for via in v.get('via') or []:
                if not isinstance(via, dict):
                    continue
                gid = re.sub(r'[^A-Za-z0-9-]', '', str(via.get('url', '')).rsplit('/', 1)[-1])[:40] or str(via.get('source', ''))
                out.append(Finding(f'NPM-{gid}', _clip(f'{name}: {via.get("title")}', 180), SEV_MAP.get(str(via.get('severity', '')).upper(), 'MEDIUM'), 'Dependências',
                                   'package-lock.json', 1, _cwe(via.get('cwe')) or 'CWE-1395', f'Faixa afetada {via.get("range")} (npm audit).',
                                   'Execute atualização compatível (npm audit fix) após revisão.' if v.get('fixAvailable') else 'Sem correção disponível; avalie substituição.',
                                   'HIGH', 'npm-audit', agent='Dependency Inspector', cvss=str((via.get('cvss') or {}).get('score') or ''),
                                   references=(_clip(via.get('url'), 200),) if via.get('url') else ()).to_dict())
        return out


class PipAudit(Adapter):
    install = 'python scripts/install_tools.py --only pip-audit'
    name = 'pip-audit'; binaries = ('pip-audit',); license = 'Apache-2.0'; homepage = 'https://github.com/pypa/pip-audit'
    kind = 'SCA (Python)'; network = True; agent = 'Dependency Inspector'
    description = 'Somente requirements com --no-deps --disable-pip: nada é instalado ou resolvido.'

    def applicable(self, root, inventory):
        return None if (root / 'requirements.txt').is_file() else 'requirements.txt ausente na raiz do projeto.'

    def command(self, exe, root, workdir, version):
        return [exe, '-r', 'requirements.txt', '--no-deps', '--disable-pip', '-f', 'json', '--progress-spinner', 'off']

    def normalize(self, data, root):
        deps = data.get('dependencies') if isinstance(data, dict) else data
        out = []
        for d in deps or []:
            for v in d.get('vulns') or []:
                aliases = [a for a in v.get('aliases') or [] if str(a).startswith('CVE-')]
                fix = ', '.join(v.get('fix_versions') or [])
                out.append(Finding(f'PIPAUDIT-{v.get("id")}', _clip(f'{d.get("name")} {d.get("version")}: {v.get("id")}', 160), 'MEDIUM', 'Dependências', 'requirements.txt', 1,
                                   'CWE-1395', f'{d.get("name")}=={d.get("version")} reportado pelo pip-audit.', f'Atualize para {fix}.' if fix else 'Sem versão corrigida informada.',
                                   'HIGH', 'pip-audit', cve=', '.join(aliases[:3]), description=_clip(v.get('description'), 500), agent='Dependency Inspector').to_dict())
        return out


class CodeQL(Adapter):
    name = 'codeql'; binaries = ('codeql',); version_args = ('version', '--format=terse'); license = 'GitHub CodeQL Terms (uso restrito)'; homepage = 'https://codeql.github.com'
    kind = 'SAST (fluxo de dados)'; integrated = False
    description = 'Não integrado: linguagens compiladas exigem build (execução do alvo) e a licença restringe o uso fora de projetos open source/GHAS.'


class SonarQube(Adapter):
    name = 'sonarqube'; binaries = ('sonar-scanner',); license = 'LGPL-3.0 (Community) / comercial'; homepage = 'https://www.sonarsource.com'
    kind = 'Qualidade/SAST'; integrated = False; network = True
    description = 'Não integrado: requer servidor SonarQube e token; planejado como importação de resultados via API.'


class OwaspZap(Adapter):
    name = 'owasp-zap'; binaries = ('zap.sh', 'zap-baseline.py', 'zap.bat'); license = 'Apache-2.0'; homepage = 'https://www.zaproxy.org'
    kind = 'DAST'; integrated = False; network = True
    description = 'Análise dinâmica separada da análise estática; somente contra ambientes autorizados com escopo definido. Não executado pelo CIS nesta versão.'


ADAPTERS = {a.name: a for a in (Semgrep(), Bandit(), Gitleaks(), OSVScanner(), Trivy(), Checkov(), NpmAudit(), PipAudit(), CodeQL(), SonarQube(), OwaspZap())}


def catalog():
    return [a.info() for a in ADAPTERS.values()]
