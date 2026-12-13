# Arquitetura técnica — CIS 0.3

## Decisões

| Decisão | Justificativa |
|---|---|
| Manter FastAPI + SQLite (stdlib `sqlite3`) | Contrato existente, zero dependências extras; camada `store` isolada permite migrar para Turso/libSQL (dialeto SQLite) sem reescrever a API. SQLAlchemy não foi adotado por não trazer ganho para o esquema atual. |
| Migrações versionadas em código (`store.MIGRATIONS`) | Atualiza bancos 0.1 com `ALTER TABLE` preservando auditorias antigas; versão registrada em `schema_migrations`. |
| Worker em processo descartável (`multiprocessing` spawn) | Isola falhas e consumo de recursos do servidor; limites POSIX (memória, CPU, tamanho de arquivo) e encerramento do grupo de processos em cancelamento/timeout. |
| Fila durável no próprio banco (0.3) | Reserva atômica (`BEGIN IMMEDIATE`), batimento e workers independentes (`python -m cis.worker`) sem adicionar Redis/Celery; ver [SCALING.md](SCALING.md). |
| Pipeline determinístico; IA opcional | Achados só vêm de regras e scanners verificáveis. LangGraph não foi adotado: o plano por perfil é fixo e rastreável; não há etapa que exija planejamento adaptativo por LLM. |
| Workspaces `real` e `demo` em arquivos SQLite separados | Separação física dos dados sintéticos (requisito do modo demonstração). Seleção por `X-CIS-Workspace` (ou `?ws=` para SSE). |
| Frontend React 18 + Vite + TypeScript + Tailwind 4 | Servido pelo próprio FastAPI a partir de `frontend/dist`; Monaco e React Flow empacotados localmente (sem CDN, compatível com CSP) e carregados sob demanda. A UI 0.1 permanece em `/legacy`. |
| SSE em vez de WebSocket | Unidirecional, simples, atravessa proxies; eventos persistidos permitem retomar após reconexão. |

## Visão geral

```mermaid
flowchart LR
 UI[React SPA] -->|REST + SSE| API[FastAPI<br/>TrustedHost · CSRF local · CSP]
 API -->|publica| Q[(Fila durável<br/>audits.status=queued)]
 Q -->|claim atômico| J[JobManager / cis.worker<br/>N slots]
 J -->|spawn + rlimits| W[Worker isolado]
 W --> ING[Ingestão segura<br/>repo/ZIP/arquivo/local]
 ING --> P[Pipeline 14 etapas]
 P --> R[Regras CIS<br/>AST + texto]
 P --> T[Adaptadores<br/>Semgrep · Bandit · Gitleaks · OSV · Trivy · Checkov · npm/pip-audit]
 P --> D[Inventário de dependências<br/>+ OSV API opt-in]
 P --> A[Arquitetura<br/>componentes · rotas · grafo de módulos]
 P --> V[Evidence Validator · dedup · classificação]
 W -->|eventos, progresso, achados| DB[(SQLite real / demo)]
 W --> S[(Snapshot somente leitura<br/>opcional)]
 API --> DB
 API --> RPT[Relatórios · SARIF · SBOM]
 API --> CP[Copilot<br/>determinístico + IA opcional]
 API --> RM[Remediation<br/>patch + reinspeção]
```

## Módulos do backend (`backend/cis`)

| Módulo | Responsabilidade |
|---|---|
| `config` | Configuração por `CIS_*`; limites de ingestão e execução |
| `models` | Contrato `Finding`, gravidades, confiança, estados de validação |
| `store` | SQLite, migrações, workspaces, projetos, auditorias, achados, eventos, correções, agendamentos, notificações, uso de IA |
| `sources` | Ingestão GitHub/GitLab/Bitbucket (allowlist + redirects restritos), ZIP seguro, cópia local restrita, arquivo individual |
| `scanners` | Motor de regras CIS (≈45 regras, 11 agentes), inventário de arquivos e rotas |
| `tools` | Adaptadores de scanners externos (detecção em tools/bin + venv + PATH, execução sem shell, timeout, normalização) e neutralização de configurações do alvo |
| `dependencies` | Parsers de manifestos/lockfiles e SBOM CycloneDX 1.5 |
| `osv`, `cvss` | Cliente OSV (opt-in) e cálculo CVSS v3.1 a partir de vetores |
| `architecture` | Componentes, relações comprovadas/inferidas, fronteiras, grafo de módulos, métricas e débitos |
| `engine` | Pipeline de 14 etapas, deduplicação, validação, classificação, indicador |
| `agents` | Registro dos 16 agentes e perfis de auditoria |
| `jobs` | Publicação na fila, consumo com N slots, processo isolado, heartbeat, cancelamento, agendador e retenção |
| `worker` | Entrypoint `python -m cis.worker` para workers separados da API |
| `remediation` | Patches determinísticos, mascaramento do diff e reinspeção |
| `reports` | Markdown, HTML, JSON, CSV, SARIF e comparação |
| `ai` | Provedores (Ollama, OpenAI, Groq, Gemini), chaves, limites de tokens, Copilot |
| `gate`, `demo`, `api`, `cli` | Security Gate, dados sintéticos, REST/SSE/SPA e CLI para CI |

## Pipeline de auditoria

1. Recebimento seguro → 2. Inventário → 3. Escopo (ref/commit, snapshot) → 4. Planejamento (perfil, disponibilidade) → 5. Análise estática → 6. Scanners e dependências → 7. Contexto arquitetural → 8. Consolidação → 9. Deduplicação (arquivo+linha+CWE; corroboração eleva a confiança) → 10. Validação de evidências → 11. Classificação (risco = peso × confiança; P1–P4) → 12. Recomendações → 13. Relatório → 14. Persistência.

Cada etapa emite eventos persistidos (`audit_events`), exibidos no Live Inspection Center.

## Estados

Auditoria: `queued → running → completed | failed | cancelled`. Reinício do serviço marca pendentes como falhas.
Achado: `REVIEW_REQUIRED` inicial; transições registradas em `finding_events` com autor, data e justificativa (obrigatória para Confirmado, Falso positivo, Risco aceito e Corrigido). Decisões de falso positivo/risco aceito são herdadas por impressão digital em auditorias seguintes do mesmo projeto.

## Frontend (`frontend/`)

`src/lib` (cliente da API, hooks, formatação) · `src/components` (design system, layout, Monaco, diff, gráficos) · `src/pages` (18 telas). Build: `npm run build` (typecheck + Vite).

## Evolução prevista

Turso como persistência remota (mesmo dialeto), worker em container sem rede para scanners offline, autenticação/RBAC antes de qualquer exposição em rede, GitHub App somente leitura, PRs a partir de patches aprovados. Ver [ROADMAP.md](ROADMAP.md).
