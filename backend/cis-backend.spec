# PyInstaller spec do backend do CIS (one-folder). Gera dist/cis-backend/cis-backend(.exe).
# Build:  pyinstaller backend/cis-backend.spec --clean --noconfirm
# O frontend NÃO é embutido aqui: o app desktop aponta CIS_FRONTEND_DIST para o dist empacotado.
from PyInstaller.utils.hooks import collect_submodules, collect_all

# Coleta COMPLETA dos pacotes com extensões/dados que o PyInstaller costuma perder.
datas, binaries, hidden = [], [], []
for pkg in ('cis', 'uvicorn', 'fastapi', 'starlette', 'pydantic', 'pydantic_core',
            'anyio', 'cryptography', 'email_validator', 'click', 'h11', 'sniffio',
            'certifi', 'idna', 'annotated_types', 'typing_extensions', 'dotenv',
            'libsql_experimental'):  # banco na nuvem (Turso); ausente => só SQLite
    try:
        d, b, h = collect_all(pkg)
        datas += d; binaries += b; hidden += h
    except Exception:
        pass

hidden += collect_submodules('uvicorn') + [
    'uvicorn.logging', 'uvicorn.loops.auto', 'uvicorn.loops.asyncio',
    'uvicorn.protocols.http.auto', 'uvicorn.protocols.http.h11_impl',
    'uvicorn.protocols.websockets.auto', 'uvicorn.protocols.websockets.wsproto_impl',
    'uvicorn.lifespan.on', 'uvicorn.lifespan.off',
]

a = Analysis(
    ['server_entry.py'],
    pathex=['.'],
    binaries=binaries,
    datas=datas,
    hiddenimports=sorted(set(hidden)),
    hookspath=[],
    runtime_hooks=[],
    excludes=['tkinter', 'matplotlib', 'numpy', 'PIL', 'pytest'],
    noarchive=False,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz, a.scripts, [],
    exclude_binaries=True,
    name='cis-backend',
    console=True,       # mantém console para diagnóstico; o Electron oculta a janela
    disable_windowed_traceback=False,
)
coll = COLLECT(exe, a.binaries, a.datas, name='cis-backend')
