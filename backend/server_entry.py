"""Ponto de entrada do backend para empacotamento (PyInstaller) e execução embutida.

Lê a porta de CIS_PORT (padrão 8765) e inicia o uvicorn servindo cis.api:app.
O app desktop (Electron) define CIS_DATA_DIR, CIS_FRONTEND_DIST, CIS_PORT e afins
antes de iniciar este processo.
"""
from __future__ import annotations

import os
import sys


def main() -> int:
    # Essencial no Windows empacotado: sem isto, cada processo filho (multiprocessing)
    # re-executa o .exe e o backend nunca sobe. No EXE usamos worker inline (sem spawn),
    # mas freeze_support é a rede de segurança.
    import multiprocessing
    multiprocessing.freeze_support()

    # Quando empacotado com PyInstaller, garante que o pacote 'cis' seja importável.
    if getattr(sys, 'frozen', False):
        base = getattr(sys, '_MEIPASS', os.path.dirname(sys.executable))
        if base not in sys.path:
            sys.path.insert(0, base)

    import uvicorn
    # Aplica o bootstrap do banco na nuvem (cloud.json) ANTES de importar o app,
    # para que o backend conecte ao Turso já na primeira abertura do banco.
    try:
        from cis import cloud_config
        cloud_config.apply_to_env()
    except Exception:  # noqa: BLE001 — nunca impedir o backend de subir por causa disso
        pass
    # Importa o app como OBJETO (não string): no .exe empacotado o import por string
    # 'cis.api:app' do uvicorn costuma falhar; passar o objeto evita isso.
    from cis.api import app

    port = int(os.environ.get('CIS_PORT', '8765'))
    host = os.environ.get('CIS_HOST', '127.0.0.1')
    uvicorn.run(app, host=host, port=port, log_level='info', workers=1, loop='asyncio')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
