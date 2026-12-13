# API REST — CIS 0.2

Base: `http://127.0.0.1:8000/api` · OpenAPI interativo em `/docs`.
Escritas exigem `X-CIS-Local: 1` e mesma origem. Workspace: `X-CIS-Workspace: real|demo` (ou `?ws=` no SSE).
Erros: 400 entrada, 403 origem/cabeçalho, 404 ausente, 409 estado incompatível, 413 tamanho, 415 formato, 422 sem transformação, 429 fila cheia.

## Sistema
| Método | Rota | Descrição |
|---|---|---|
| GET | `/health` | Estado, versão, workspace, modo do worker |
| GET | `/system/diagnostics` | Ambiente, limites, banco, scanners |
| GET | `/dashboard` | Dados do Command Center |

## Projetos
| GET/POST | `/projects` | Listar (`?archived=true`) / criar `{name, source_type: repo|zip|file|local, source_url, default_ref, owner, tags, config}` |
|---|---|---|
| GET/PATCH/DELETE | `/projects/{id}` | Detalhe com auditorias e agendamentos / atualizar / excluir (com auditorias) |
| POST | `/projects/{id}/scan?profile=` | Reauditar repositório |

## Auditorias
| Método | Rota | Descrição |
|---|---|---|
| POST | `/audits` | `{source_type: repo|local, url, ref, local_path, project_id, profile, agents, scanners, allow_network, authorized}` → 202 |
| POST | `/audits/zip` | Corpo binário; `X-CIS-Authorized: 1`; query `profile, project_id, name, filename (arquivo individual), allow_network, agents, scanners` |
| POST | `/audits/github` | Compatibilidade 0.1 |
| GET | `/audits` · `/audits/{id}` | Histórico (`?project_id=`) / detalhe com resultado e achados |
| POST | `/audits/{id}/cancel` | Cancelamento cooperativo (forçado após 10 s) |
| DELETE | `/audits/{id}` | Exclui auditoria finalizada e snapshot |
| GET | `/audits/{id}/events?after=` · `/audits/{id}/stream` | Eventos (JSON) / Server-Sent Events |
| GET | `/audits/compare?base=&head=` | Novos, corrigidos, persistentes |
| GET | `/audits/{id}/report?kind=&format=&base=` | `kind`: executive, technical, full, critical, dependencies, architecture, remediation, comparison, predeploy · `format`: md, html, json, csv, sarif, sbom |
| GET | `/audits/{id}/export` | JSON completo (compatibilidade) |
| GET | `/audits/{id}/gate` | Avaliação do Security Gate |
| GET | `/audits/{id}/attack-surface` | Componentes com achados associados, relações, rotas |

## Achados e código
| GET | `/findings` | Busca com `q, severity, status, confidence, category, scanner, cwe, audit_id, project_id, sort, page, page_size` + facetas |
|---|---|---|
| GET | `/audits/{id}/findings/{fid}` | Detalhe, histórico, correções |
| POST | `/audits/{id}/findings/{fid}/status` | `{status, note}` (nota obrigatória para CONFIRMED, FALSE_POSITIVE, RISK_ACCEPTED, FIXED) |
| GET | `/audits/{id}/files` · `/file?path=` · `/search?q=` · `/diff?base=&path=` | Explorador de código (somente leitura, mascarado) |

## Agentes, scanners, IA
| GET | `/agents` · `/agents/{name}/activity` | Registro, estado e histórico |
|---|---|---|
| PUT | `/agents/{name}/config` | `{provider, model}` |
| GET | `/scanners` · `/profiles` · `/rules` | Catálogos |
| POST | `/copilot` | `{audit_id, question, use_ai, include_code}` |
| GET | `/ai/providers` · POST `/ai/test` | Status e teste de conectividade |
| PUT/DELETE | `/ai/keys/{provider}` | Chave no cofre do sistema (keyring) |

## Correções, automação, dados
| POST | `/audits/{id}/findings/{fid}/remediation` | Gera proposta com reinspeção |
|---|---|---|
| GET | `/remediations?audit_id=` · POST `/remediations/{id}/decision` · GET `/remediations/{id}/patch` | Lista, decisão `{status: APPROVED|REJECTED, note}`, download (só aprovados) |
| GET/POST | `/schedules` · PATCH/DELETE `/schedules/{id}` | Agendamentos |
| POST | `/gate/evaluate` · `/webhooks/github` | Gate · webhook (HMAC `X-Hub-Signature-256`) |
| GET/POST | `/notifications` · `/notifications/read` | Notificações |
| GET/PUT | `/settings` · `/settings/{section}` | Seções: privacy, limits, ai, scanners, ui, gate |
| GET | `/data/export` · POST `/data/purge {confirm: "EXCLUIR"}` | Exportação e exclusão |
| POST | `/demo/seed` | Recria o workspace de demonstração |

## Contrato do achado

`id, fingerprint, rule, title, category, description, severity (CRITICAL..INFO), confidence (HIGH|MEDIUM|LOW), status, file, line, end_line, evidence, conditions, impact, cwe, cve, cvss (somente de fonte verificável), remediation, tests, references, scanner, agent, sources[], corroborated, validation{evidence_verified, checks[], notes[]}, snippet (mascarado, opcional), risk_score, priority (P1–P4)`.

## Banco (SQLite, esquema v1 de migração)

`projects, audits, findings, finding_events, audit_events, remediations, schedules, notifications, settings, ai_usage, schema_migrations`.
