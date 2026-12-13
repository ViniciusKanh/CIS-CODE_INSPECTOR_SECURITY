"""Execução de auditorias em worker isolado, com fila, limites e cancelamento.

Modo ``process`` (padrão): cada auditoria roda em um processo filho descartável
(multiprocessing ``spawn``). Em POSIX o filho cria nova sessão e aplica limites
de memória (RLIMIT_AS), CPU (RLIMIT_CPU) e tamanho de arquivo (RLIMIT_FSIZE); o
pai encerra todo o grupo de processos em caso de cancelamento ou timeout.
Em Windows, os limites de recurso não são aplicados (apenas timeout/cancelamento).

Modo ``inline``: executa na thread do gerenciador (usado em testes rápidos).
"""
from __future__ import annotations

import multiprocessing
import os
import shutil
import signal
import threading
import time
import traceback
from pathlib import Path
from tempfile import TemporaryDirectory

from . import config, store
from .engine import STAGES, STAGE_INDEX, Cancelled, Context, run_pipeline
from .masking import mask_text
from .sources import SourceError, copy_local, extract_zip, fetch_repository, write_single


class QueueFull(RuntimeError):
    pass


def snapshot_dir(ws: str, audit_id: str) -> Path:
    return store.data_dir() / 'snapshots' / ws / audit_id


class DBContext(Context):
    """Contexto que persiste eventos e progresso, e consulta pedidos de cancelamento."""

    def __init__(self, audit_id: str, ws: str):
        super().__init__()
        self.audit_id = audit_id
        self.ws = ws
        self._last_check = 0.0
        self._cancel = False

    def emit(self, kind, message, stage=None, agent=None, data=None):
        super().emit(kind, message, stage, agent, data)
        store.add_event(self.audit_id, kind, mask_text(message), stage, agent, data, ws=self.ws)

    def progress(self, stage):
        idx = STAGE_INDEX.get(stage, 0)
        store.set_progress(self.audit_id, stage, round(idx / len(STAGES), 3), ws=self.ws)

    def cancelled(self):
        now = time.monotonic()
        if now - self._last_check > 0.3:
            self._last_check = now
            st = store.status_of(self.audit_id, ws=self.ws)
            self._cancel = bool(st and st['cancel_requested'])
        return self._cancel


def _ingest(spec, tmp: Path, ctx: DBContext):
    kind = spec['kind']
    meta = {'source': spec.get('source'), 'source_type': kind, 'ref': spec.get('ref') or '', 'commit': None, 'provider': None}
    if kind == 'repo':
        ctx.emit('info', f'Baixando snapshot do repositório (ref {spec.get("ref") or "padrão"}).', stage='intake', agent='Orchestrator')
        archive = tmp / 'source.zip'
        info = fetch_repository(spec['url'], archive, spec.get('ref') or '')
        meta.update(provider=info['provider'], commit=info['commit'])
        root = extract_zip(archive, tmp / 'source')
    elif kind == 'zip':
        archive = tmp / 'source.zip'
        shutil.copyfile(spec['upload'], archive)
        root = extract_zip(archive, tmp / 'source')
    elif kind == 'local':
        root = copy_local(spec['local_path'], tmp / 'source')
    elif kind == 'file':
        root = write_single(spec['filename'], Path(spec['upload']).read_bytes(), tmp / 'source')
    else:
        raise SourceError('Origem não suportada.')
    if meta['commit']:
        store.set_progress(spec['audit_id'], 'intake', 0.02, commit_sha=meta['commit'], ws=spec['ws'])
    return root, meta


def execute(spec: dict):
    """Executa uma auditoria completa (no processo atual)."""
    ws, audit_id = spec['ws'], spec['audit_id']
    store.workspace.set(ws)
    ctx = DBContext(audit_id, ws)
    store.update(audit_id, 'running', ws=ws)
    ctx.emit('audit', 'Auditoria iniciada.', stage='intake', agent='Orchestrator')
    try:
        with TemporaryDirectory(prefix='cis-') as directory:
            tmp = Path(directory)
            root, meta = _ingest(spec, tmp, ctx)
            options = dict(spec.get('options') or {})
            settings = store.get_settings(ws)
            options['allow_network'] = bool(options.get('allow_network')) and bool(settings['privacy'].get('allow_network'))
            options['tool_timeout'] = settings['limits'].get('tool_timeout', config.TOOL_TIMEOUT)
            options['retain_snippets'] = bool(settings['privacy'].get('retain_source', True))
            options['ephemeral_root'] = True
            options['workdir'] = str(tmp / 'work')
            disabled = set(settings['scanners'].get('disabled') or [])
            if options.get('scanners') is not None:
                options['scanners'] = [s for s in options['scanners'] if s not in disabled]
            if settings['privacy'].get('retain_source', True):
                options['snapshot_dir'] = str(snapshot_dir(ws, audit_id))
            result = run_pipeline(root, options, ctx, meta)
            ctx.progress('persist')
            ctx.emit('stage', 'Persistindo resultados.', stage='persist', agent='Report Generator')
            store.update(audit_id, 'completed', result, ws=ws)
            ctx.emit('audit', f'Auditoria concluída: {len(result["findings"])} achados, indicador {result["score"]["value"]}/100.', stage='persist', agent='Orchestrator')
            _post_completion(audit_id, result, ws)
    except Cancelled:
        store.update(audit_id, 'cancelled', error='Auditoria cancelada pelo usuário.', ws=ws)
        ctx.emit('audit', 'Auditoria cancelada com segurança; arquivos temporários removidos.', agent='Orchestrator')
        shutil.rmtree(snapshot_dir(ws, audit_id), ignore_errors=True)
    except SourceError as exc:
        store.update(audit_id, 'failed', error=str(exc), ws=ws)
        ctx.emit('error', str(exc), agent='Orchestrator')
    except Exception as exc:  # noqa: BLE001 — falha registrada sem detalhes sensíveis
        store.update(audit_id, 'failed', error='Falha interna na auditoria. Nenhum resultado conclusivo disponível.', ws=ws)
        ctx.emit('error', f'Falha interna ({type(exc).__name__}).', agent='Orchestrator', data={'trace': mask_text(traceback.format_exc()[-1500:])})


def _post_completion(audit_id, result, ws):
    from .gate import evaluate
    settings = store.get_settings(ws)
    gate = evaluate(result['findings'], settings['gate'])
    counts = result['counts']
    store.notify('error' if not gate['passed'] else 'info', 'Auditoria concluída' + ('' if gate['passed'] else ' — Security Gate reprovado'),
                 f'{counts["CRITICAL"]} críticas, {counts["HIGH"]} altas, {counts["MEDIUM"]} médias. ' + ('; '.join(gate['reasons']) if not gate['passed'] else 'Gate aprovado.'),
                 link=f'/audits/{audit_id}', ws=ws)


def _apply_limits():
    """Limites do processo filho (POSIX). Valores 0 desativam o limite."""
    try:
        os.setsid()
    except (AttributeError, OSError):
        pass
    try:
        import resource
    except ImportError:
        return
    mem = config.WORKER_MEMORY_MB * 1024 * 1024
    for res, value in ((resource.RLIMIT_AS, mem), (resource.RLIMIT_CPU, config.SCAN_TIMEOUT + 60), (resource.RLIMIT_FSIZE, 1024 * 1024 * 1024)):
        if value:
            try:
                resource.setrlimit(res, (value, value))
            except (ValueError, OSError):
                pass


def _child(data_dir: str, spec: dict):
    config.DATA = Path(data_dir)
    store.DATA = None
    _apply_limits()
    execute(spec)


WAKE = threading.Event()  # acorda workers do mesmo processo quando uma tarefa é publicada


def enqueue(spec: dict):
    """Publica uma auditoria (já criada com status 'queued') na fila durável do banco."""
    ws = spec['ws']
    if store.count_pending(ws=ws) >= config.MAX_QUEUE:
        raise QueueFull(f'Fila cheia ({config.MAX_QUEUE} auditorias aguardando); tente novamente mais tarde.')
    store.save_spec(spec['audit_id'], spec, ws=ws)
    WAKE.set()


class JobManager:
    """Consome a fila durável com N threads; cada auditoria roda em processo isolado (ou inline).

    Vários processos (``python -m cis.worker``) podem consumir o mesmo banco: a reserva é atômica
    (``BEGIN IMMEDIATE``), então cada auditoria é executada por um único worker.
    """

    def __init__(self, workers: int | None = None, name: str | None = None):
        import socket
        self.workers = max(1, workers or config.WORKERS)
        self.id = name or f'{socket.gethostname()}:{os.getpid()}'
        self.threads: list[threading.Thread] = []
        self.stopping = threading.Event()
        self.running: dict[str, object] = {}

    def start(self):
        self.stopping.clear()
        self.threads = [threading.Thread(target=self._loop, args=(i,), name=f'cis-worker-{i}', daemon=True) for i in range(self.workers)]
        for t in self.threads:
            t.start()

    def stop(self):
        self.stopping.set()
        WAKE.set()
        for t in self.threads:
            t.join(timeout=10)

    def submit(self, spec: dict):
        """Compatibilidade: equivale a ``enqueue``."""
        enqueue(spec)

    def _claim(self, slot):
        for ws in store.WORKSPACES:
            spec = store.claim_next(f'{self.id}#{slot}', ws=ws)
            if spec:
                return spec
        return None

    def _loop(self, slot):
        while not self.stopping.is_set():
            try:
                spec = self._claim(slot)
            except Exception:  # noqa: BLE001 — banco momentaneamente indisponível
                spec = None
            if not spec:
                WAKE.wait(1.0)
                WAKE.clear()
                continue
            self.running[spec['audit_id']] = spec
            try:
                if config.WORKER_MODE == 'inline':
                    execute(spec)
                else:
                    self._run_process(spec)
            except Exception:  # noqa: BLE001
                store.update(spec['audit_id'], 'failed', error='Falha ao iniciar o worker isolado.', ws=spec['ws'])
            finally:
                self.running.pop(spec['audit_id'], None)
                if spec.get('upload'):
                    Path(spec['upload']).unlink(missing_ok=True)

    def _run_process(self, spec):
        ctx = multiprocessing.get_context('spawn')
        proc = ctx.Process(target=_child, args=(str(store.data_dir()), spec), name=f'cis-audit-{spec["audit_id"][:8]}', daemon=True)
        proc.start()
        deadline = time.monotonic() + config.SCAN_TIMEOUT
        reason = None
        cancel_seen = None
        last_beat = 0.0
        while proc.is_alive():
            proc.join(0.5)
            if time.monotonic() - last_beat > 5:
                # Batimento do supervisor: ferramentas longas não emitem eventos, mas o worker está vivo.
                last_beat = time.monotonic()
                store.heartbeat(spec['audit_id'], ws=spec['ws'])
            st = store.status_of(spec['audit_id'], ws=spec['ws'])
            if st and st['cancel_requested']:
                # O filho cancela cooperativamente entre etapas; se uma ferramenta bloquear, força após 10 s.
                cancel_seen = cancel_seen or time.monotonic()
                if time.monotonic() - cancel_seen > 10:
                    reason = 'cancelled'
            if time.monotonic() > deadline:
                reason = 'timeout'
            if self.stopping.is_set():
                reason = 'shutdown'
            if reason:
                # Cancelamento cooperativo primeiro; depois encerramento do grupo de processos.
                proc.join(5)
                if proc.is_alive():
                    _kill(proc)
                break
        st = store.status_of(spec['audit_id'], ws=spec['ws'])
        if st and st['status'] in ('queued', 'running'):
            msg = {'timeout': f'Tempo limite da auditoria ({config.SCAN_TIMEOUT}s) excedido.', 'cancelled': 'Auditoria cancelada.',
                   'shutdown': 'Serviço encerrado durante a auditoria.'}.get(reason, f'Worker encerrado inesperadamente (código {proc.exitcode}); possível limite de recursos.')
            store.update(spec['audit_id'], 'cancelled' if reason == 'cancelled' else 'failed', error=msg, ws=spec['ws'])
            store.add_event(spec['audit_id'], 'error', msg, agent='Orchestrator', ws=spec['ws'])
            shutil.rmtree(snapshot_dir(spec['ws'], spec['audit_id']), ignore_errors=True)


def _kill(proc):
    try:
        if hasattr(os, 'killpg'):
            os.killpg(proc.pid, signal.SIGKILL)
        else:
            proc.kill()
    except (ProcessLookupError, PermissionError, OSError):
        proc.kill()
    proc.join(5)


class Scheduler:
    """Agendamentos periódicos e retenção de dados (somente workspace real)."""

    def __init__(self, enqueue):
        self.enqueue = enqueue
        self.stopping = threading.Event()
        self.thread = None
        self.last_retention = 0.0

    def start(self):
        self.thread = threading.Thread(target=self._loop, name='cis-scheduler', daemon=True)
        self.thread.start()

    def stop(self):
        self.stopping.set()

    def tick(self):
        token = store.workspace.set('real')
        try:
            for sch in store.due_schedules(ws='real'):
                project = store.get_project(sch['project_id'], ws='real')
                store.mark_schedule_run(sch['id'], sch['interval_hours'], ws='real')
                if project and project['source_type'] == 'repo':
                    try:
                        self.enqueue(project, sch['profile'], 'schedule')
                    except Exception as exc:  # noqa: BLE001
                        store.notify('warning', 'Agendamento não executado', f'{project["name"]}: {exc}', ws='real')
            if time.monotonic() - self.last_retention > 3600:
                self.last_retention = time.monotonic()
                days = int(store.get_settings('real')['privacy'].get('retention_days') or 0)
                if days > 0:
                    for aid in store.expired_audits(days, ws='real'):
                        store.delete(aid, ws='real')
                        shutil.rmtree(snapshot_dir('real', aid), ignore_errors=True)
        finally:
            store.workspace.reset(token)

    def _loop(self):
        while not self.stopping.wait(30):
            try:
                self.tick()
            except Exception:  # noqa: BLE001
                pass
