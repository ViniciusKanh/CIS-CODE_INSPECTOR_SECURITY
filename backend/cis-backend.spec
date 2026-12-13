# PyInstaller spec do backend do CIS (one-folder). Gera dist/cis-backend/cis-backend(.exe).
# Build:  pyinstaller backend/cis-backend.spec --clean --noconfirm
# O frontend NÃO é embutido aqui: o app desktop aponta CIS_FRONTEND_DIST para o dist empacotado.
from PyInstaller.utils.hooks import collect_submodules

hidden = (
    collect_submodules('cis')
    + collect_submodules('uvicorn')
    + collect_submodules('fastapi')
    + collect_submodules('cryptography')
    + ['anyio', 'sniffio', 'click', 'h11', 'starlette', 'pydantic']
)

a = Analysis(
    ['server_entry.py'],
    pathex=['.'],
    binaries=[],
    datas=[('cis', 'cis')],   # inclui o pacote (dados/migrações internas)
    hiddenimports=hidden,
    hookspath=[],
    runtime_hooks=[],
    excludes=['tkinter', 'matplotlib', 'numpy', 'PIL'],
    noarchive=False,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz, a.scripts, [],
    exclude_binaries=True,
    name='cis-backend',
    console=True,       # console oculto pelo Electron; facilita diagnóstico
    disable_windowed_traceback=False,
)
coll = COLLECT(exe, a.binaries, a.datas, name='cis-backend')
