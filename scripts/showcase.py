#!/usr/bin/env python3
"""Gera capturas de tela e um vídeo do CIS em uso, para o README.

Sobe o backend com um workspace de demonstração semeado, navega pelas telas com o
Playwright, salva PNGs em docs/media/ e grava um vídeo (webm → mp4/gif se houver ffmpeg).
Atualiza o bloco de showcase do README entre marcadores.

Uso:
    python scripts/showcase.py            # usa a build existente de frontend/dist
    python scripts/showcase.py --no-readme
"""
from __future__ import annotations

import argparse
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MEDIA = ROOT / 'docs' / 'media'
BACKEND = ROOT / 'backend'

ADMIN_EMAIL = os.environ.get('CIS_ADMIN_EMAIL', 'viniciussouza742@gmail.com')
ADMIN_PASS = os.environ.get('CIS_ADMIN_PASSWORD', '123456789')

# Telas capturadas (rota, nome do arquivo, legenda, workspace).
SHOTS = [
    ('/', 'command-center', 'Command Center — postura de segurança consolidada', 'demo'),
    ('/projects', 'project-registry', 'Project Registry — projetos auditados', 'demo'),
    ('/scan/new', 'new-scan', 'New Security Scan — assistente de auditoria', 'real'),
    ('/agents', 'agent-operations', 'Agent Operations — orquestração dos agentes', 'demo'),
    ('/vulnerabilities', 'vulnerabilities', 'Vulnerability Explorer — achados classificados', 'demo'),
    ('/threat', 'attack-paths', 'Attack Paths — caminhos de ataque por evidências', 'demo'),
    ('/settings', 'settings', 'Configurações — provedores de IA e modelos', 'real'),
    ('/admin', 'admin', 'Painel Admin — contas, IA, Turso e marca', 'real'),
]


def free_port() -> int:
    s = socket.socket()
    s.bind(('127.0.0.1', 0))
    p = s.getsockname()[1]
    s.close()
    return p


def wait_http(url: str, timeout: float = 40) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        try:
            urllib.request.urlopen(url, timeout=2)
            return True
        except Exception:  # noqa: BLE001
            time.sleep(0.5)
    return False


def start_backend(port: int, data_dir: str) -> subprocess.Popen:
    env = {**os.environ, 'CIS_DATA_DIR': data_dir, 'CIS_COOKIE_SECURE': '0',
           'CIS_ADMIN_EMAIL': ADMIN_EMAIL, 'CIS_ADMIN_PASSWORD': ADMIN_PASS,
           'CIS_ALLOWED_HOSTS': f'127.0.0.1,localhost,127.0.0.1:{port}'}
    proc = subprocess.Popen([sys.executable, '-m', 'uvicorn', 'cis.api:app', '--host', '127.0.0.1', '--port', str(port)],
                            cwd=str(BACKEND), env=env)
    if not wait_http(f'http://127.0.0.1:{port}/api/health'):
        proc.terminate()
        raise SystemExit('Backend não respondeu a tempo.')
    return proc


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument('--no-readme', action='store_true', help='não atualizar o README')
    ap.add_argument('--no-video', action='store_true', help='pular a gravação de vídeo')
    args = ap.parse_args()

    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        raise SystemExit('Instale o Playwright: pip install playwright && python -m playwright install chromium')

    if not (ROOT / 'frontend' / 'dist' / 'index.html').exists():
        raise SystemExit('frontend/dist ausente. Rode antes: cd frontend && npm ci && npm run build')

    MEDIA.mkdir(parents=True, exist_ok=True)
    port = free_port()
    base = f'http://127.0.0.1:{port}'
    data_dir = tempfile.mkdtemp(prefix='cis-showcase-')
    proc = start_backend(port, data_dir)
    vdir = Path(tempfile.mkdtemp(prefix='cis-vid-'))

    try:
        with sync_playwright() as p:
            launch_kw = {'args': ['--no-sandbox']}
            if os.environ.get('CIS_CHROME_PATH'):
                launch_kw['executable_path'] = os.environ['CIS_CHROME_PATH']
            browser = p.chromium.launch(**launch_kw)
            ctx_kwargs = {'viewport': {'width': 1440, 'height': 900}, 'device_scale_factor': 2}
            if not args.no_video:
                ctx_kwargs['record_video_dir'] = str(vdir)
                ctx_kwargs['record_video_size'] = {'width': 1440, 'height': 900}
            ctx = browser.new_context(**ctx_kwargs)
            pg = ctx.new_page()

            # Login
            pg.goto(base, wait_until='networkidle'); pg.wait_for_timeout(600)
            pg.screenshot(path=str(MEDIA / 'login.png'))
            pg.fill('input[type=email]', ADMIN_EMAIL)
            pg.fill('input[type=password]', ADMIN_PASS)
            pg.click('button[type=submit]'); pg.wait_for_timeout(1500)

            # Semeia o workspace de demonstração e aguarda a auditoria concluir
            try:
                pg.request.post(f'{base}/api/demo/seed', headers={'X-CIS-Local': '1', 'X-CIS-Workspace': 'demo'})
                print('Demo semeada; aguardando auditoria…')
                _wait_demo_ready(pg, base)
            except Exception as exc:  # noqa: BLE001
                print(f'Aviso: seed demo falhou ({exc}); seguindo sem dados.')

            captured = []
            for route, name, caption, ws in SHOTS:
                try:
                    _set_ws(pg, ws)
                    pg.goto(base + route, wait_until='networkidle'); pg.wait_for_timeout(1400)
                    pg.screenshot(path=str(MEDIA / f'{name}.png'))
                    captured.append((name, caption))
                    print(f'  ✓ {name}')
                except Exception as exc:  # noqa: BLE001
                    print(f'  ✗ {name}: {exc}')

            ctx.close()  # finaliza o vídeo
            browser.close()

        # Converte o vídeo, se houver ffmpeg
        video_rel = None
        vids = list(vdir.glob('*.webm'))
        if vids and not args.no_video:
            src = vids[0]
            if shutil.which('ffmpeg'):
                mp4 = MEDIA / 'walkthrough.mp4'
                subprocess.run(['ffmpeg', '-y', '-i', str(src), '-vcodec', 'libx264', '-crf', '28',
                                '-pix_fmt', 'yuv420p', '-movflags', '+faststart', str(mp4)],
                               check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                if mp4.exists():
                    video_rel = 'docs/media/walkthrough.mp4'
            if not video_rel:
                shutil.copy(src, MEDIA / 'walkthrough.webm')
                video_rel = 'docs/media/walkthrough.webm'

        if not args.no_readme:
            _update_readme(captured, video_rel)
        print(f'Showcase gerado em {MEDIA}')
        return 0
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except Exception:  # noqa: BLE001
            proc.kill()
        shutil.rmtree(data_dir, ignore_errors=True)
        shutil.rmtree(vdir, ignore_errors=True)


def _set_ws(pg, ws: str) -> None:
    pg.evaluate("(w) => { try { localStorage.setItem('cis.workspace', w) } catch(e){} }", ws)


def _wait_demo_ready(pg, base: str, timeout: float = 150) -> None:
    end = time.time() + timeout
    while time.time() < end:
        try:
            r = pg.request.get(f'{base}/api/audits?limit=1', headers={'X-CIS-Workspace': 'demo'})
            data = r.json()
            items = data if isinstance(data, list) else data.get('items', [])
            if items and items[0].get('status') in ('completed', 'failed'):
                time.sleep(2)
                return
        except Exception:  # noqa: BLE001
            pass
        time.sleep(3)


def _update_readme(captured, video_rel) -> None:
    readme = ROOT / 'README.md'
    start, end = '<!-- CIS:SHOWCASE:START -->', '<!-- CIS:SHOWCASE:END -->'
    lines = ['## 📸 O CIS em uso', '',
             '> Capturas e vídeo gerados automaticamente a cada push pela action `showcase.yml`.', '']
    if video_rel:
        lines += [f'https://github.com/ViniciusKanh/CIS-CODE_INSPECTOR_SECURITY/raw/main/{video_rel}', '']
    lines.append('<table>')
    for i in range(0, len(captured), 2):
        lines.append('<tr>')
        for name, caption in captured[i:i + 2]:
            lines.append(f'<td width="50%"><img src="docs/media/{name}.png" alt="{caption}"><br><sub>{caption}</sub></td>')
        lines.append('</tr>')
    lines.append('</table>')
    block = start + '\n' + '\n'.join(lines) + '\n' + end

    text = readme.read_text(encoding='utf-8') if readme.exists() else '# CIS — Code Inspector Security\n'
    if start in text and end in text:
        pre = text[:text.index(start)]
        post = text[text.index(end) + len(end):]
        text = pre + block + post
    else:
        text = text.rstrip() + '\n\n' + block + '\n'
    readme.write_text(text, encoding='utf-8')
    print('README atualizado.')


if __name__ == '__main__':
    raise SystemExit(main())
