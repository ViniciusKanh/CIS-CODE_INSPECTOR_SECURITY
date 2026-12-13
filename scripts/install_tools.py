"""Provisiona os scanners de segurança usados pelo CIS (Windows, Linux e macOS).

Uso (a partir da raiz do projeto, com o Python do venv do CIS):

    .venv\\Scripts\\python.exe scripts\\install_tools.py            # Windows: tudo o que for suportado
    python scripts/install_tools.py --only gitleaks osv-scanner     # somente alguns
    python scripts/install_tools.py --list                          # o que está instalado

- Ferramentas Python (bandit, semgrep, pip-audit, checkov) são instaladas com pip no MESMO
  interpretador que roda o CIS; o CIS as encontra mesmo sem ativar o venv.
- Binários (gitleaks, osv-scanner) são baixados das releases oficiais no GitHub para tools/bin,
  com versão fixa e SHA-256 fixado neste arquivo: arquivo com hash diferente é descartado.
- Nada é executado a partir do código auditado; este script só roda quando o operador decide.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import platform
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOLS_DIR = ROOT / 'tools' / 'bin'

# Versões fixas (pip). Atualize em conjunto com os testes de normalização.
PIP_TOOLS = {
    'bandit': 'bandit==1.9.4',
    'semgrep': 'semgrep==1.189.0',
    'pip-audit': 'pip-audit==2.10.1',
    'checkov': 'checkov==3.4.15',
}
# Binários: (url, sha256, nome do executável dentro do pacote ou None se o download já é o binário)
GITLEAKS = '8.30.0'
OSV = '2.3.0'
BINARIES = {
    'gitleaks': {
        ('windows', 'x64'): (f'https://github.com/gitleaks/gitleaks/releases/download/v{GITLEAKS}/gitleaks_{GITLEAKS}_windows_x64.zip',
                             '54fe94f644b832dd08e8c3a5915efb3bfa862386d59fb27ca0792cb687a83573', 'gitleaks.exe'),
        ('linux', 'x64'): (f'https://github.com/gitleaks/gitleaks/releases/download/v{GITLEAKS}/gitleaks_{GITLEAKS}_linux_x64.tar.gz',
                           '79a3ab579b53f71efd634f3aaf7e04a0fa0cf206b7ed434638d1547a2470a66e', 'gitleaks'),
        ('linux', 'arm64'): (f'https://github.com/gitleaks/gitleaks/releases/download/v{GITLEAKS}/gitleaks_{GITLEAKS}_linux_arm64.tar.gz',
                             'b4cbbb6ddf7d1b2a603088cd03a4e3f7ce48ee7fd449b51f7de6ee2906f5fa2f', 'gitleaks'),
        ('darwin', 'x64'): (f'https://github.com/gitleaks/gitleaks/releases/download/v{GITLEAKS}/gitleaks_{GITLEAKS}_darwin_x64.tar.gz',
                            'ca221d012d247080c2f6f61f4b7a83bffa2453806b0c195c795bbe9a8c775ed5', 'gitleaks'),
        ('darwin', 'arm64'): (f'https://github.com/gitleaks/gitleaks/releases/download/v{GITLEAKS}/gitleaks_{GITLEAKS}_darwin_arm64.tar.gz',
                              'b251ab2bcd4cd8ba9e56ff37698c033ebf38582b477d21ebd86586d927cf87e7', 'gitleaks'),
    },
    'osv-scanner': {
        ('windows', 'x64'): (f'https://github.com/google/osv-scanner/releases/download/v{OSV}/osv-scanner_windows_amd64.exe',
                             '479b1b8d43dd490aadb9fbb6648af53ad3aedcb29104a89f597514cbcd61f229', None),
        ('linux', 'x64'): (f'https://github.com/google/osv-scanner/releases/download/v{OSV}/osv-scanner_linux_amd64',
                           'e774e5770c31d60745c067be5f69bf3b46641b6d0e0ed87fd65e569cda35dc50', None),
        ('linux', 'arm64'): (f'https://github.com/google/osv-scanner/releases/download/v{OSV}/osv-scanner_linux_arm64',
                             '68da4208d90436d75ee669fa5ea6969949b78ecd29330f16a87976333bef3b88', None),
        ('darwin', 'x64'): (f'https://github.com/google/osv-scanner/releases/download/v{OSV}/osv-scanner_darwin_amd64',
                            'ffdd31e58db21089900516687bb2ac8c4d95e7b0e6cf5884e400c094584a89fa', None),
        ('darwin', 'arm64'): (f'https://github.com/google/osv-scanner/releases/download/v{OSV}/osv-scanner_darwin_arm64',
                              'eb8d8cfb9155a276b1de16d05802eaafe657cd162819ba6607453205b725a9b8', None),
    },
}
MANUAL = {
    'trivy': 'Windows: winget install AquaSecurity.Trivy · Linux/macOS: veja https://trivy.dev (verifique a assinatura da release).',
    'npm-audit': 'Instale Node.js LTS (inclui npm): https://nodejs.org',
}
DEFAULT = ['bandit', 'semgrep', 'gitleaks', 'osv-scanner', 'pip-audit']  # checkov é pesado: use --only checkov
MAX_DOWNLOAD = 200 * 1024 * 1024


def system_arch():
    system = {'Windows': 'windows', 'Linux': 'linux', 'Darwin': 'darwin'}.get(platform.system())
    machine = platform.machine().lower()
    arch = 'arm64' if machine in {'arm64', 'aarch64'} else 'x64' if machine in {'amd64', 'x86_64'} else machine
    return system, arch


def download(url: str) -> bytes:
    if not url.startswith('https://github.com/'):
        raise RuntimeError('Origem não permitida.')
    req = urllib.request.Request(url, headers={'User-Agent': 'CIS-install-tools'})
    with urllib.request.urlopen(req, timeout=120) as r:
        data = r.read(MAX_DOWNLOAD + 1)
    if len(data) > MAX_DOWNLOAD:
        raise RuntimeError('Download acima do limite.')
    return data


def install_binary(name: str) -> str:
    system, arch = system_arch()
    entry = BINARIES[name].get((system, arch))
    if not entry:
        return f'sem binário oficial mapeado para {system}/{arch}; instale manualmente.'
    url, expected, member = entry
    data = download(url)
    digest = hashlib.sha256(data).hexdigest()
    if digest != expected:
        raise RuntimeError(f'SHA-256 divergente para {name} ({digest[:16]}…); download descartado.')
    TOOLS_DIR.mkdir(parents=True, exist_ok=True)
    exe = name + ('.exe' if system == 'windows' else '')
    target = TOOLS_DIR / exe
    if member is None:
        payload = data
    elif url.endswith('.zip'):
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            payload = z.read(member)
    else:
        with tarfile.open(fileobj=io.BytesIO(data), mode='r:gz') as t:
            f = t.extractfile(member)
            if f is None:
                raise RuntimeError('Executável não encontrado no pacote.')
            payload = f.read()
    with tempfile.NamedTemporaryFile(dir=TOOLS_DIR, delete=False) as tmp:
        tmp.write(payload)
    Path(tmp.name).replace(target)
    if system != 'windows':
        target.chmod(0o755)
    return f'instalado em {target.relative_to(ROOT)} (sha256 verificado)'


def install_pip(name: str) -> str:
    proc = subprocess.run([sys.executable, '-m', 'pip', 'install', '--disable-pip-version-check', PIP_TOOLS[name]], capture_output=True, text=True)
    if proc.returncode != 0:
        tail = (proc.stderr or proc.stdout).strip().splitlines()[-3:]
        raise RuntimeError('pip falhou: ' + ' | '.join(tail))
    return f'instalado via pip ({PIP_TOOLS[name]})'


def status():
    sys.path.insert(0, str(ROOT / 'backend'))
    try:
        from cis.tools import catalog  # noqa: E402
    except ImportError:  # ex.: etapa de build da imagem, antes de copiar o backend
        print('  (backend do CIS indisponível; estado não verificado)')
        return
    for t in catalog():
        state = 'não integrado' if not t['integrated'] else (f'OK {t["version"]}' if t['available'] else 'ausente')
        print(f'  {t["name"]:<12} {state:<16} {"" if t["available"] or not t["install"] else "→ " + t["install"]}')


def main(argv=None):
    p = argparse.ArgumentParser(description='Instala scanners de segurança para o CIS.')
    p.add_argument('--only', nargs='+', choices=sorted({*PIP_TOOLS, *BINARIES, *MANUAL}))
    p.add_argument('--list', action='store_true', help='Mostra o estado atual e sai.')
    a = p.parse_args(argv)
    if a.list:
        status()
        return 0
    failures = 0
    for name in a.only or DEFAULT:
        try:
            if name in MANUAL:
                msg = 'instalação manual: ' + MANUAL[name]
            elif name in BINARIES:
                msg = install_binary(name)
            else:
                msg = install_pip(name)
            print(f'[ok]    {name}: {msg}')
        except Exception as exc:  # noqa: BLE001 — relata e segue para a próxima ferramenta
            failures += 1
            print(f'[falha] {name}: {exc}')
    print('\nEstado após a instalação:')
    status()
    if shutil.which('npm') is None:
        print('\nObservação: npm não encontrado — npm audit ficará indisponível.')
    return 1 if failures else 0


if __name__ == '__main__':
    raise SystemExit(main())
