# DEVELOPMENT_STATUS — CIS

Atualizado em 13/12/2026 · versão 0.5.0

## Diagnóstico inicial (0.1)

MVP local bem estruturado (~670 linhas): FastAPI + SQLite, frontend HTML estático, extração ZIP endurecida, 7 regras (AST/regex), fila em memória (thread), integrações Ollama e Semgrep apenas via CLI separada. 22 testes passando. Limitações: sem projetos, sem migrações, sem eventos reais, sem scanners integrados ao fluxo, sem dependências/CVE, worker sem isolamento, UI de página única.

## Funcionalidades implementadas (0.2)

**Fundação:** migrações versionadas (bancos 0.1 são atualizados preservando auditorias e achados) · projetos · workspaces real/demo em bancos separados · ingestão GitHub/GitLab/Bitbucket com ref e detecção de commit, token GitHub somente leitura, ZIP, arquivo individual, diretório local restrito · worker em processo isolado com limites POSIX, timeout e cancelamento · eventos persistidos e SSE · notificações · retenção.

**Motor:** pipeline de 14 etapas · 16 agentes registrados (11 inspetores de detecção) · ~45 regras determinísticas (OWASP/CWE, LLM Top 10, LGPD) · inventário de rotas com heurística de autorização · adaptadores para Semgrep, Bandit, Gitleaks, OSV-Scanner, Trivy, Checkov, npm audit e pip-audit (CodeQL, SonarQube e ZAP registrados como não integrados, com motivo) · neutralização de configurações do alvo · OSV API opt-in com CVSS v3.1 calculado · inventário de dependências (10 formatos) e SBOM CycloneDX · arquitetura (componentes com evidência, relações comprovadas/inferidas, grafo de módulos, ciclos, coesão) · deduplicação com corroboração · Evidence Validator · classificação P1–P4 · indicador documentado.

**IA e correções:** provedores Ollama/OpenAI/Groq/Gemini com chaves em env/keyring, limites e registro de tokens · Security Copilot determinístico + IA com verificação de citações e sem envio de código por padrão · Remediation Advisor com 8 transformações, diff mascarado, reinspeção, aprovação humana e exportação `.patch`.

**Relatórios e automação:** 9 tipos × MD/HTML (PDF por impressão)/JSON/CSV/SARIF/CycloneDX · comparação entre auditorias · Security Gate configurável · webhooks GitHub com HMAC · agendamentos · CLI com `--gate`, `--sarif`, `--markdown`, `--profile`, `--repo/--ref` · Dockerfile e docker-compose endurecidos.

**Frontend:** React 18 + Vite + TypeScript strict + Tailwind 4 + Lucide + Recharts + React Flow + Monaco (enxuto, local) · design system com tokens e logotipo original (horizontal, compacto, monocromático, favicon) · 18 telas conectadas à API real · modo demonstração sinalizado · UI 0.1 preservada em `/legacy`.

## 0.5.0 — contas, cofre de segredos, Painel Admin e remodelação visual

**Cofre de segredos (`cis/vault.py`):** cifragem Fernet (`cryptography`, agora dependência de núcleo). Chave-mestra via `CIS_SECRET_KEY` ou arquivo local `data/secret.key` (0600). **Corrige a chave do Gemini:** `ai.get_key/set_key/delete_key` passam a persistir a chave cifrada em banco — resolve o erro "Cofre do sistema indisponível (instale keyring)". Ordem: variável de ambiente → cofre cifrado → keyring (legado).

**Contas e autenticação (`cis/accounts.py`, banco global `data/accounts.db`):** usuários com PBKDF2-HMAC-SHA256 (salt por usuário), sessões por cookie HttpOnly (token só em hash, 14 dias), segredos cifrados e configuração de apps (turso/github/ai/branding). Admin semeado `viniciussouza742@gmail.com` (senha trocável; `CIS_ADMIN_EMAIL`/`CIS_ADMIN_PASSWORD` sobrescrevem). Middleware exige login para `/api/*` (exceto health/auth/bootstrap/webhook), mantendo a proteção CSRF `X-CIS-Local`. Endpoints de auth (login/logout/register/me/senha) e admin (CRUD de usuários, config de IA/Turso/marca, chaves cifradas).

**Frontend:** login (identidade SOC), menu de perfil no topo, Painel Admin (Usuários, Integrações de IA, Turso, Marca) e página de Perfil. Barra superior com busca global (Ctrl K) + sino + perfil; PageHeader virou banner com barra de acento verde em todas as telas (sem imagens de terceiros).

**Turso:** credenciais guardadas cifradas; migração efetiva dos dados fica para etapa posterior na camada `store.py`.

## 0.4.0 — diagnóstico profundo e IA de análise

- **Rastreamento de dados (taint) — `taint.py`:** análise intraprocedural da AST Python (fonte→sanitizador→sink). Achados de injeção alcançados por fluxo confirmado sobem para confiança alta e ganham o campo `taint`; novos achados de path traversal (`CIS-PY-020`, CWE-22) derivam do fluxo. Falso-positivo cai quando há sanitização (`int()`, `shlex.quote`, `secure_filename`, …).
- **Modelagem de ameaças e caminhos de ataque — `threat.py`:** encadeia rota → entrada não sanitizada → sink → ativo, com STRIDE, pré-condições, impacto, componentes e IDs de evidência. Classificação de exposição (crítico/alto/moderado/baixo). Determinístico, sem executar ataques.
- **IA de análise — `ai.py`:** narrativa de ataque (red team analítico, sem exploits) e triagem assistida de falso-positivo (sugestão; estado continua humano), via `POST /api/ai/analysis`. Copilot ganhou a intenção "caminhos de ataque". Mesmas travas: metadados por padrão, código só com permissão, citações verificadas, limite de tokens.
- **Interface:** nova tela **Attack Paths** (`/threat`) e relatório `kind=threat`. Endpoint `GET /api/audits/{id}/threat`.
- **Limite mantido por princípio:** o CIS não realiza intrusão ativa nem DAST não autorizado; teste dinâmico exige ambiente e escopo autorizados por você.

## 0.3.0 — scanners e escalabilidade

- **Correção:** no Windows, scanners instalados via pip no venv não eram encontrados quando o servidor rodava sem ativar o venv (`.venv\Scripts\python.exe -m uvicorn`). A busca agora inclui `tools/bin` e o diretório do interpretador (`tools.search_path`).
- **Provisionamento:** `scripts/install_tools.py` instala bandit, semgrep, pip-audit e checkov (versões fixas) e baixa gitleaks 8.30.0 e osv-scanner 2.3.0 com SHA-256 fixado; `--list` mostra o estado. A UI mostra o comando de instalação de cada scanner indisponível.
- **Fila durável:** auditorias persistidas com especificação; reserva atômica entre processos; heartbeat; fila sobrevive a reinícios; cancelamento imediato de itens na fila; limite de pendentes (`CIS_MAX_QUEUE`).
- **Workers separados:** `python -m cis.worker --workers N [--with-scheduler]`; `CIS_EMBEDDED_WORKER=0` na API; docker-compose com api + worker escalável + scheduler; imagem Docker com scanners provisionados.
- **GitHub:** pyproject (`pip install .` → comandos `cis` e `cis-worker`), CI (Python 3.10/3.12, scanners reais, frontend, autoauditoria com SARIF), Dependabot, política de segurança, guia de contribuição e templates.

## Em desenvolvimento / parcial

- Validação contextual assistida por IA (o Evidence Validator é determinístico; IA só no Copilot).
- PDF nativo no servidor (hoje: HTML imprimível).
- Verificação de versões desatualizadas e licenças transitivas completas (exige consulta a registros).
- Tema claro (tokens prontos; apenas tema escuro implementado).

## Planejado

Autenticação/RBAC e multiusuário · Turso · worker em container sem rede para scanners offline · GitHub App e PRs a partir de patches aprovados · notificações externas · frontend na Vercel com backend separado · análise de histórico Git autorizada · DAST isolado (ZAP) com escopo e autorização.

## Arquivos alterados/criados

Backend: `backend/cis/{config,models,store,sources,scanners,tools,dependencies,osv,cvss,architecture,engine,agents,jobs,remediation,reports,ai,gate,demo,masking,api,cli}.py` (novos: masking, tools, dependencies, osv, cvss, architecture, engine, jobs, remediation, reports, ai, gate, demo).
Frontend: `frontend/` (novo projeto React; build em `frontend/dist`); UI anterior movida para `frontend-legacy/`.
Testes: `tests/conftest.py` (novo), `tests/test_platform.py` (novo), `tests/test_units.py` (novo), `tests/test_api.py` e `tests/test_engine.py` (adaptados).
Infra/docs: `Dockerfile`, `docker-compose.yml`, `.dockerignore`, `.gitignore`, `.github/workflows/tests.yml`, `start.sh`, `start.ps1`, `requirements-optional.txt`, `rules/semgrep.yml`, `examples/demo-report.json`, `README.md`, `AGENTS.md`, `docs/*` (novos: SECURITY_SCORE, DESIGN_SYSTEM, brand/).

## Decisões arquiteturais

Ver tabela em docs/ARCHITECTURE.md (SQLite stdlib em vez de SQLAlchemy; worker multiprocessing em vez de Celery/Redis; pipeline determinístico em vez de LangGraph; SSE; bancos separados para demo; Monaco empacotado sem serviços de linguagem).

## Testes executados

Ver docs/VALIDATION.md: 82 passaram + 3 ignorados sem scanners; suíte também executada no computador do usuário (Python 3.10); execução com Semgrep, Bandit e Gitleaks reais; build do frontend sem erros; 18 telas sem erros de console.

## Problemas conhecidos

- Em Windows nativo não há limites de memória/CPU no worker (apenas timeout); use Docker para isolamento forte.
- Heurísticas geram falsos positivos (ex.: SQL dinâmico com identificadores validados recebe confiança baixa, mas ainda aparece).
- O agendador roda dentro do processo da API; com o serviço desligado, execuções são feitas na próxima verificação.
- `style-src 'unsafe-inline'` é necessário para Monaco/Recharts.
- O `.venv` existente no projeto é do Windows; recrie-o se usar outro sistema.

## Próximas tarefas (prioridade)

1. Autenticação local (token de sessão) antes de qualquer uso fora de 127.0.0.1.
1b. Banco compartilhado (Turso/PostgreSQL) para workers em várias máquinas — requer aprovação (docs/SCALING.md).
2. Worker em container efêmero sem rede para scanners offline (Semgrep, Bandit, Gitleaks, Checkov).
3. Validar OSV/Trivy/npm/pip-audit em ambiente com rede e registrar versões testadas.
4. Conjunto de avaliação (verdadeiros/falsos positivos) para medir precisão das regras e da validação assistida por IA.
5. PDF nativo e PRs a partir de patches aprovados (GitHub App somente leitura + permissão de PR explícita).

