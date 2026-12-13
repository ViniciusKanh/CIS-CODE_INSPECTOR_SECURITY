"""Worker de auditorias independente da API.

Permite escalar horizontalmente a execução: a API (com ``CIS_EMBEDDED_WORKER=0``) apenas publica
auditorias na fila durável e um ou mais workers as executam:

    python -m cis.worker --workers 2

Todos os processos devem apontar para o mesmo ``CIS_DATA_DIR`` (banco e snapshots). Com SQLite isso
significa a mesma máquina/volume; para vários hosts é necessário um banco compartilhado (ver docs/SCALING.md).
"""
import argparse
import signal
import threading

from . import config, store
from .jobs import JobManager, Scheduler


def main(argv=None):
    p = argparse.ArgumentParser(description='Worker de auditorias do CIS')
    p.add_argument('--workers', type=int, default=config.WORKERS, help='Auditorias simultâneas neste processo')
    p.add_argument('--name', default=None, help='Identificador do worker (padrão: host:pid)')
    p.add_argument('--with-scheduler', action='store_true', help='Também executa agendamentos e retenção (use em apenas um worker)')
    a = p.parse_args(argv)
    store.init_all()
    manager = JobManager(a.workers, a.name)
    stop = threading.Event()
    scheduler = None
    if a.with_scheduler:
        from .api import _enqueue_project
        scheduler = Scheduler(_enqueue_project)
        scheduler.start()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, lambda *_: stop.set())
        except (ValueError, OSError):
            pass
    manager.start()
    print(f'CIS worker {manager.id} ativo ({manager.workers} slot(s), modo {config.WORKER_MODE}, dados {store.data_dir()}). Ctrl+C para encerrar.')
    while not stop.wait(1):
        pass
    print('Encerrando: aguardando auditorias em andamento serem finalizadas/encerradas…')
    if scheduler:
        scheduler.stop()
    manager.stop()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
