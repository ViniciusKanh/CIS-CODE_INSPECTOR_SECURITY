# Escalabilidade do CIS

## Estado atual (0.3)

```mermaid
flowchart LR
 UI[SPA React] --> API[API FastAPI<br/>sem estado de execução]
 API -->|INSERT queued + spec| DB[(SQLite<br/>fila durável)]
 W1[Worker 1<br/>python -m cis.worker] -->|BEGIN IMMEDIATE<br/>claim atômico| DB
 W2[Worker N] -->|claim atômico| DB
 W1 --> P1[processo isolado por auditoria]
 W2 --> P2[processo isolado por auditoria]
 S[Worker --with-scheduler] --> DB
```

- **Fila durável no banco:** auditorias ficam em `audits` com `status='queued'` e a especificação em `spec`. Sobrevivem a reinícios da API.
- **Reserva atômica:** `store.claim_next()` usa `BEGIN IMMEDIATE`, então vários workers (threads ou processos) nunca executam a mesma auditoria. Coberto por teste com 6 consumidores concorrentes.
- **Batimento (heartbeat):** o supervisor atualiza `audits.heartbeat` a cada 5 s; ao iniciar, auditorias em execução sem batimento há mais de 180 s são marcadas como falhas (worker perdido).
- **API e workers desacoplados:** `CIS_EMBEDDED_WORKER=0` faz a API apenas publicar; `python -m cis.worker --workers N` executa. Um único worker deve rodar `--with-scheduler` (agendamentos e retenção).
- **Limites:** `CIS_MAX_QUEUE` (pendentes por workspace, padrão 20), `CIS_WORKERS` (slots por processo), tempo, memória e CPU por auditoria.

### Executar

```bash
# Uma máquina, processos separados
CIS_EMBEDDED_WORKER=0 python -m uvicorn cis.api:app --app-dir backend --host 127.0.0.1 --port 8000
PYTHONPATH=backend python -m cis.worker --workers 2 --with-scheduler
PYTHONPATH=backend python -m cis.worker --workers 2          # quantos quiser, mesmo CIS_DATA_DIR

# Docker Compose (api + worker + scheduler)
docker compose up -d --build
docker compose up -d --scale worker=3
```

## Limites desta etapa

- SQLite exige que API e workers compartilhem o mesmo volume (uma máquina ou volume local). Não use SQLite sobre NFS/SMB.
- Snapshots de código ficam em `CIS_DATA_DIR/snapshots`, também no volume compartilhado.
- Sem autenticação: continue em 127.0.0.1 até a etapa de autenticação.

## Próxima etapa (requer aprovação — muda a arquitetura)

| Item | Proposta | Motivo |
|---|---|---|
| Banco compartilhado | Turso/libSQL (mesmo dialeto SQLite) ou PostgreSQL, atrás da camada `store` | Workers em várias máquinas; a reserva atômica vira `SELECT … FOR UPDATE SKIP LOCKED` (Postgres) |
| Snapshots | Armazenamento de objetos (S3/MinIO) com URLs internas e criptografia | Desacoplar disco local dos workers |
| Fila | Manter a fila no banco até ~dezenas de auditorias simultâneas; Redis/Celery só se a latência de polling ou o volume justificarem | Evitar componente extra sem necessidade |
| Workers | Container efêmero por auditoria, sem rede para scanners offline, rootless | Isolamento forte e escala elástica |
| API | Autenticação (OIDC), RBAC, isolamento por organização (tenant) | Uso multiusuário |
| Frontend | Build estático na Vercel apontando para a API | Requisito previsto no projeto |

A interface da camada `store` já concentra todo o acesso ao banco (consultas parametrizadas), o que limita a troca do backend de persistência a esse módulo.
