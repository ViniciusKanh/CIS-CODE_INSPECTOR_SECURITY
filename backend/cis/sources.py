"""Ingestão restrita: arquivos são dados, nunca programas executados.

Origens suportadas:
- GitHub (público; privado somente com token em ``CIS_GITHUB_TOKEN``), GitLab.com e Bitbucket Cloud públicos;
- arquivo ZIP enviado pelo usuário;
- diretório local dentro de ``CIS_LOCAL_ROOTS`` (desativado por padrão);
- arquivo individual.

Proteções: allowlist de hosts por provedor, redirecionamentos restritos, sem proxy do
sistema por padrão, limites de tamanho/entradas/razão de compressão, rejeição de
links simbólicos, caminhos absolutos, travessia, nomes reservados do Windows e duplicatas.
"""
import os
import re
import shutil
import stat
import urllib.error
import urllib.request
from pathlib import Path, PurePosixPath
from urllib.parse import quote, urlsplit
import zipfile

from . import config
from .config import MAX_ARCHIVE, MAX_ENTRIES, MAX_UNPACKED, MAX_COMPRESSION_RATIO


class SourceError(ValueError):
    pass


REPO = re.compile(r'https://github\.com/([A-Za-z0-9-]{1,39})/([A-Za-z0-9_.-]{1,100})/?\Z')
GITLAB = re.compile(r'https://gitlab\.com/((?:[A-Za-z0-9_.-]{1,100}/){1,5}[A-Za-z0-9_.-]{1,100})/?\Z')
BITBUCKET = re.compile(r'https://bitbucket\.org/([A-Za-z0-9_.-]{1,100})/([A-Za-z0-9_.-]{1,100})/?\Z')
REF = re.compile(r'[A-Za-z0-9._/-]{1,200}\Z')
RESERVED = {'CON', 'PRN', 'AUX', 'NUL', *(f'COM{i}' for i in range(1, 10)), *(f'LPT{i}' for i in range(1, 10))}
HOSTS = {
    'github': {'api.github.com', 'codeload.github.com'},
    'gitlab': {'gitlab.com'},
    'bitbucket': {'bitbucket.org', 'bbuseruploads.s3.amazonaws.com'},
}


def validate_ref(ref):
    if not ref:
        return ''
    ref = ref.strip()
    if not REF.fullmatch(ref) or '..' in ref or ref.startswith(('/', '-')) or ref.endswith('/'):
        raise SourceError('Branch, tag ou commit inválido.')
    return ref


def parse_repo(value: str):
    """Retorna (provedor, identificador normalizado) ou lança SourceError."""
    value = (value or '').strip()
    if m := REPO.fullmatch(value):
        owner, repo = m.groups(); repo = repo.removesuffix('.git')
        if repo in ('', '.', '..') or owner.startswith('-'):
            raise SourceError('Nome de repositório inválido.')
        return 'github', f'{owner}/{repo}'
    if m := GITLAB.fullmatch(value):
        path = m.group(1).removesuffix('.git')
        if any(p in ('', '.', '..') for p in path.split('/')) or '/-/' in f'/{path}/':
            raise SourceError('Caminho GitLab inválido.')
        return 'gitlab', path
    if m := BITBUCKET.fullmatch(value):
        owner, repo = m.groups(); repo = repo.removesuffix('.git')
        if repo in ('', '.', '..') or owner in ('.', '..'):
            raise SourceError('Nome de repositório inválido.')
        return 'bitbucket', f'{owner}/{repo}'
    raise SourceError('Informe a raiz do repositório: https://github.com/org/repo, https://gitlab.com/grupo/projeto ou https://bitbucket.org/org/repo (sem token, branch ou parâmetros na URL).')


def archive_url(value: str, ref: str = ''):
    provider, ident = parse_repo(value)
    ref = validate_ref(ref)
    if provider == 'github':
        return provider, f'https://api.github.com/repos/{ident}/zipball' + (f'/{quote(ref, safe="")}' if ref else '')
    if provider == 'gitlab':
        url = f'https://gitlab.com/api/v4/projects/{quote(ident, safe="")}/repository/archive.zip'
        return provider, url + (f'?sha={quote(ref, safe="")}' if ref else '')
    return provider, f'https://bitbucket.org/{ident}/get/{quote(ref or "HEAD", safe="")}.zip'


def github_url(value: str) -> str:
    """Compatibilidade 0.1: valida e retorna a URL de zipball do GitHub."""
    provider, url = archive_url(value)
    if provider != 'github':
        raise SourceError('Informe https://github.com/organizacao/repositorio (sem branch, token ou parâmetros).')
    return url


class SafeRedirect(urllib.request.HTTPRedirectHandler):
    def __init__(self, hosts):
        super().__init__()
        self.hosts = hosts

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        u = urlsplit(newurl)
        if u.scheme != 'https' or u.hostname not in self.hosts or u.port not in (None, 443):
            raise SourceError('Redirecionamento externo bloqueado.')
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def opener_for(hosts):
    handlers = [] if config.USE_SYSTEM_PROXY else [urllib.request.ProxyHandler({})]
    return urllib.request.build_opener(*handlers, SafeRedirect(hosts))


def fetch_repository(value: str, target: Path, ref: str = ''):
    """Baixa snapshot do repositório. Retorna metadados (provedor, ref, commit detectado)."""
    provider, url = archive_url(value, ref)
    req = urllib.request.Request(url, headers={'User-Agent': f'CIS-local/{config.VERSION}', 'Accept': 'application/vnd.github+json' if provider == 'github' else '*/*'})
    token = os.environ.get('CIS_GITHUB_TOKEN', '') if provider == 'github' else ''
    if token:
        # Cabeçalho não reenviado em redirecionamentos (add_unredirected_header).
        req.add_unredirected_header('Authorization', f'Bearer {token}')
    try:
        with opener_for(HOSTS[provider]).open(req, timeout=30) as response, target.open('wb') as out:
            size = 0
            while chunk := response.read(64 * 1024):
                size += len(chunk)
                if size > MAX_ARCHIVE:
                    raise SourceError(f'Repositório acima do limite de {MAX_ARCHIVE // (1024 * 1024)} MiB.')
                out.write(chunk)
    except SourceError:
        raise
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 403, 404):
            raise SourceError('Repositório inacessível: verifique se é público (ou se a integração autorizada foi configurada), a branch informada e o limite da API.') from exc
        raise SourceError(f'Falha HTTP {exc.code} ao baixar o repositório.') from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise SourceError('Não foi possível baixar o repositório. Verifique a conectividade, o tamanho e o limite da API.') from exc
    return {'provider': provider, 'ref': ref or 'padrão', 'commit': detect_commit(target)}


def fetch_github(value: str, target: Path):
    """Compatibilidade 0.1."""
    github_url(value)
    return fetch_repository(value, target)


def detect_commit(archive: Path):
    """Snapshots de GitHub/GitLab/Bitbucket nomeiam a pasta raiz com o hash do commit."""
    try:
        with zipfile.ZipFile(archive) as z:
            first = next((i.filename for i in z.infolist()), '')
    except (zipfile.BadZipFile, OSError):
        return None
    top = first.split('/')[0]
    m = re.search(r'-([0-9a-f]{7,40})$', top)
    return m.group(1) if m else None


def _check_name(name: str):
    parts = name.rstrip('/').split('/')
    if (not name or name.startswith('/') or '\\' in name or any(
            p in {'', '.', '..'} or ':' in p or p.endswith(('.', ' ')) or
            any(ord(c) < 32 or c in '<>"|?*' for c in p) or p.split('.')[0].upper() in RESERVED for p in parts)):
        raise SourceError('Caminho inseguro no ZIP.')
    return parts


def extract_zip(archive: Path, target: Path):
    if archive.stat().st_size > MAX_ARCHIVE:
        raise SourceError('Arquivo ZIP acima do limite.')
    target.mkdir(parents=True, exist_ok=True)
    seen = set()
    try:
        with zipfile.ZipFile(archive) as z:
            entries = z.infolist()
            if len(entries) > MAX_ENTRIES or sum(e.file_size for e in entries) > MAX_UNPACKED:
                raise SourceError('Limites de extração excedidos.')
            total = 0
            for entry in entries:
                name = entry.filename
                parts = _check_name(name)
                key = '/'.join(parts).casefold()
                if key in seen:
                    raise SourceError('Caminhos duplicados no ZIP.')
                seen.add(key)
                mode = stat.S_IFMT(entry.external_attr >> 16)
                if mode not in (0, stat.S_IFREG, stat.S_IFDIR) or entry.flag_bits & 1:
                    raise SourceError('Links, arquivos especiais e ZIP criptografado não são aceitos.')
                if entry.compress_size and entry.file_size > 1024 * 1024 and entry.file_size / entry.compress_size > MAX_COMPRESSION_RATIO:
                    raise SourceError('Razão de compressão suspeita (possível ZIP Bomb).')
                if any(p.casefold() == '.git' for p in parts):
                    continue
                dest = target.joinpath(*PurePosixPath(name).parts)
                if entry.is_dir():
                    dest.mkdir(parents=True, exist_ok=True)
                    continue
                dest.parent.mkdir(parents=True, exist_ok=True)
                with z.open(entry) as src, dest.open('xb') as out:
                    written = 0
                    while chunk := src.read(64 * 1024):
                        total += len(chunk); written += len(chunk)
                        if total > MAX_UNPACKED or written > entry.file_size + 1024:
                            raise SourceError('Limite real de extração excedido.')
                        out.write(chunk)
    except (zipfile.BadZipFile, NotImplementedError, RuntimeError, OSError) as exc:
        raise SourceError('ZIP inválido ou estrutura de arquivos incompatível.') from exc
    children = list(target.iterdir())
    return children[0] if len(children) == 1 and children[0].is_dir() else target


def copy_local(path: str, target: Path):
    """Copia um diretório local autorizado (dentro de CIS_LOCAL_ROOTS) sem seguir links."""
    if not config.LOCAL_ROOTS:
        raise SourceError('Projetos locais estão desativados. Defina CIS_LOCAL_ROOTS com as pastas permitidas.')
    try:
        src = Path(path).resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise SourceError('Diretório local inexistente.') from exc
    if not src.is_dir() or not any(src == root or root in src.parents for root in config.LOCAL_ROOTS):
        raise SourceError('Diretório fora das raízes locais autorizadas.')
    target.mkdir(parents=True, exist_ok=True)
    total = count = 0
    for current, dirs, files in os.walk(src, followlinks=False):
        dirs[:] = [d for d in dirs if d.casefold() != '.git' and not Path(current, d).is_symlink()]
        for name in files:
            file = Path(current, name)
            if file.is_symlink() or not file.is_file():
                continue
            count += 1; total += file.stat().st_size
            if count > MAX_ENTRIES or total > MAX_UNPACKED:
                raise SourceError('Limites de cópia do projeto local excedidos.')
            dest = target / file.relative_to(src)
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(file, dest)
    return target


def write_single(name: str, content: bytes, target: Path):
    """Prepara um arquivo individual para inspeção."""
    if len(content) > config.MAX_FILE:
        raise SourceError('Arquivo individual acima do limite.')
    parts = _check_name((name or '').strip())
    if len(parts) != 1:
        raise SourceError('Informe somente o nome do arquivo.')
    target.mkdir(parents=True, exist_ok=True)
    (target / parts[0]).write_bytes(content)
    return target
