# Roadmap de engenharia

| Fase | Escopo | Estado | Critério de aceite |
|---|---|---|---|
| 0 — MVP | ZIP, GitHub público, regras locais, dashboard, histórico | Entregue (0.1) | Testes de ingestão e fluxo |
| 1 — Fundação | Migrações, projetos, workspaces real/demo, worker isolado com limites, cancelamento, eventos | Entregue (0.2) | Worker em processo separado; interrupções marcadas; testes |
| 2 — Design system | React/Vite/TS/Tailwind, logotipo, 18 telas, Monaco, React Flow, Recharts | Entregue (0.2) | Build sem erros; telas sem dados fictícios fora do workspace demo |
| 3 — Core Security | Motor de 14 etapas, 16 agentes, ~45 regras, adaptadores de 8 scanners, OSV, dedup, validação, explorer, live | Entregue (0.2) | Semgrep, Bandit e Gitleaks executados de verdade; demais com normalizadores testados |
| 4 — IA | Provedores, Copilot com citações verificadas, limites de tokens | Parcial | Falta: validação contextual por IA (Evidence Validator assistido) com avaliação de precisão; testes contra provedores reais |
| 5 — Inteligência arquitetural | Superfície de ataque, grafo de módulos, dependências, arquitetura | Entregue (0.2) | Relações comprovadas vs inferidas com evidência |
| 6 — Correções e automação | Patches + reinspeção + aprovação, relatórios (MD/HTML/JSON/CSV/SARIF/SBOM), gates, webhooks, agendamentos | Parcial | Falta: PDF nativo, PRs a partir de patches, GitHub App, notificações externas (e-mail/Slack) |
| 7 — Validação | Testes, revisão de segurança, documentação | Contínuo | Ver VALIDATION.md |
| 8 — Produção | Autenticação/RBAC, multiusuário, Turso, worker em container sem rede, frontend na Vercel com backend separado, observabilidade | Planejado | Pentest independente, backup/restore, gestão de segredos |

Próximas tarefas priorizadas em [DEVELOPMENT_STATUS.md](../DEVELOPMENT_STATUS.md). Não apresentar funcionalidade planejada como implementada; implantação pública exige revisão arquitetural independente.
