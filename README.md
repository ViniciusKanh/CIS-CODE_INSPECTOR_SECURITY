# CIS — Code Inspector Security

[![CIS](https://github.com/ViniciusKanh/CIS-CODE_INSPECTOR_SECURITY/actions/workflows/tests.yml/badge.svg)](https://github.com/ViniciusKanh/CIS-CODE_INSPECTOR_SECURITY/actions/workflows/tests.yml)

**Versão 0.6.0 · Plataforma de auditoria defensiva de código-fonte**

O CIS recebe um repositório (GitHub, GitLab.com, Bitbucket), um ZIP, um arquivo individual ou um diretório local autorizado, e produz uma auditoria rastreável: achados com arquivo/linha, CWE, evidência validada, confiança, estado de validação, recomendações, patches revisáveis, SBOM, SARIF e relatórios. Combina **regras determinísticas próprias**, **scanners especializados reais** (Semgrep, Bandit, Gitleaks, OSV, Trivy, Checkov, npm audit, pip-audit) e **IA opcional** apenas para explicação.

> O CIS nunca executa o código analisado, nunca instala dependências do alvo e nunca envia código a terceiros sem autorização explícita. Não é certificação de segurança nem pentest: a ausência de achados não comprova segurança.

## Início rápido

Requisitos: Python 3.10+ (recomendado 3.12). Clone: `git clone https://github.com/ViniciusKanh/CIS-CODE_INSPECTOR_SECURITY.git`. Node.js 20+ só é necessário para modificar o frontend — o build já está em `frontend/dist`.

**Windows (PowerShell)**

```powershell
cd C:\dev\CIS
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m uvicorn cis.api:app --app-dir backend --host 127.0.0.1 --port 8000
```

**Linux/macOS:** `./start.sh` · **Docker:** `docker compose up --build` (publica somente em 127.0.0.1).

Abra http://127.0.0.1:8000. Para explorar sem configurar nada, alterne para **Demonstração** no topo e clique em *Ativar demonstração*: dois projetos sintéticos são auditados pelo motor real em um banco separado (`data/demo.db`).

A interface antiga (0.1) continua disponível em `/legacy`.

### Ative os scanners (recomendado)

Sem ferramentas externas o CIS usa apenas as próprias regras — e a tela de auditoria mostra os scanners como *indisponíveis*. Para instalá-los no mesmo ambiente do CIS:

```powershell
.\.venv\Scripts\python.exe scripts\install_tools.py          # bandit, semgrep, gitleaks, osv-scanner, pip-audit
.\.venv\Scripts\python.exe scripts\install_tools.py --list   # estado de cada ferramenta
```

Ferramentas Python vão para o venv do CIS (encontradas mesmo sem ativar o venv); Gitleaks e OSV-Scanner são baixados das releases oficiais para `tools/bin` com **SHA-256 fixado** no script. Checkov: `--only checkov`. Trivy e npm: instalação manual (instruções no `--list`).

### Escalar (API + workers)

As auditorias ficam numa **fila durável no banco** e podem ser executadas por vários workers:

```bash
CIS_EMBEDDED_WORKER=0 python -m uvicorn cis.api:app --app-dir backend --host 127.0.0.1 --port 8000
PYTHONPATH=backend python -m cis.worker --workers 2 --with-scheduler
docker compose up -d --build && docker compose up -d --scale worker=3
```

Detalhes e próximos passos (Turso/PostgreSQL, armazenamento de objetos, containers efêmeros) em [docs/SCALING.md](docs/SCALING.md).

## Módulos da interface

| Módulo | O que faz |
|---|---|
| Security Command Center | Postura (indicador documentado), abertas/corrigidas, evolução, categorias, cobertura, agentes, scanners, projetos de maior risco, prioridades, atividade |
| Project Registry | Cadastro de projetos (repo/ZIP/arquivo/local), branch, commit, linguagens, frameworks, dependências, histórico |
| New Security Scan | Assistente em 7 etapas, 9 perfis (Quick, Standard, Deep, Architecture, Dependency, Secrets, API, AI, Custom) com disponibilidade real das ferramentas |
| Live Inspection Center | Progresso por eventos reais do worker (SSE), 14 etapas, agentes, ferramentas, logs mascarados, cancelamento seguro |
| Agent Operations Center | 16 agentes com identidade, ferramentas, limites, histórico e fluxo interativo (React Flow) refletindo o estado real |
| Vulnerability Explorer / Investigation | Busca, facetas, agrupamento, paginação; investigação com Monaco somente leitura, validação, histórico de estados e patches |
| Code Intelligence Explorer | Árvore, busca, símbolos, dependências entre módulos, marcadores por linha, comparação entre versões |
| Attack Surface Map | Componentes, fronteiras de confiança, rotas e fluxos sensíveis — relações comprovadas vs. inferidas |
| Attack Paths (Threat) | Modelagem de ameaças: caminhos de ataque fundamentados em fluxo de dados (taint), STRIDE, exposição e diagnóstico ofensivo por IA (opt-in) — sem executar ataques |
| Dependency Intelligence | Inventário direto/transitivo, licenças, versões não fixadas, OSV (opt-in), SBOM CycloneDX |
| Secrets Inspector | Credenciais sempre mascaradas, classificação e procedimento de rotação |
| Architecture Intelligence | Grafo de módulos, acoplamento, coesão, ciclos, débitos técnicos |
| Security Copilot | Respostas fundamentadas com citações `arquivo:linha [id]`; funciona sem IA; IA opcional com verificação de citações |
| AI Remediation Center | Patches determinísticos, diff, reinspeção automática, aprovação humana, exportação `.patch` |
| Security Reports | 9 tipos × Markdown, HTML/PDF (impressão), JSON, CSV, SARIF 2.1.0, CycloneDX 1.5 |
| Audit History | Comparação entre auditorias: novas, corrigidas, persistentes, variação do indicador |
| Security Automation | Agendamentos, Security Gate, webhooks GitHub (HMAC), exemplo de CI/CD |
| Settings | Provedores de IA e chaves (keyring/env), scanners, limites, privacidade, retenção, exportação/exclusão, diagnóstico, metodologia |

## CLI e CI/CD

```powershell
$env:PYTHONPATH = "backend"
.\.venv\Scripts\python.exe -m cis.cli --zip examples\demo.zip --authorized --profile standard --output report.json
.\.venv\Scripts\python.exe -m cis.cli --repo https://github.com/org/repo --ref main --authorized --gate --sarif cis.sarif --markdown cis.md
```

Saída `1` quando o Security Gate reprova (`--gate`) ou com `--fail-on-high`; `2` em erro de ingestão. Exemplo de workflow em *Security Automation*.

## Scanners externos (opcionais)

Instale no PATH do servidor; o CIS detecta versão automaticamente e marca como **indisponível** o que não estiver instalado — nunca há resultado simulado. Ferramentas que precisam de rede (OSV, Trivy, npm audit, pip-audit) só rodam com *Settings › Privacidade › Permitir rede* **e** opção explícita na auditoria. Detalhes em [docs/INTEGRATIONS.md](docs/INTEGRATIONS.md).

## Variáveis de ambiente principais

| Variável | Padrão | Uso |
|---|---|---|
| `CIS_DATA_DIR` | `./data` | Bancos (`cis.db`, `demo.db`) e snapshots |
| `CIS_LOCAL_ROOTS` | vazio (desativado) | Pastas permitidas para auditoria de projetos locais (separadas por `;` no Windows) |
| `CIS_GITHUB_TOKEN` | — | Token **somente leitura** para repositórios privados GitHub |
| `CIS_GITHUB_WEBHOOK_SECRET` | — | Ativa `POST /api/webhooks/github` com HMAC |
| `CIS_WORKER_MODE` | `process` | `process` (isolado) ou `inline` |
| `CIS_EMBEDDED_WORKER` | `1` | `0` = API só publica na fila; execute `python -m cis.worker` |
| `CIS_WORKERS` / `CIS_MAX_QUEUE` | 1 / 20 | Auditorias simultâneas por processo / pendentes na fila |
| `CIS_TOOLS_DIR` | `./tools/bin` | Binários de scanners provisionados |
| `CIS_SCAN_TIMEOUT` / `CIS_TOOL_TIMEOUT` | 900 / 300 s | Limites de tempo |
| `CIS_WORKER_MEMORY_MB` | 4096 | Limite de memória do worker (POSIX) |
| `OPENAI_API_KEY`, `GEMINI_API_KEY`, `GROQ_API_KEY` | — | Provedores de IA opcionais |

## Testes

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m pytest -q
cd frontend; npm ci; npm run build   # typecheck + build
```

## Documentação

[Arquitetura](docs/ARCHITECTURE.md) · [Modelagem de ameaças](docs/THREAT_MODELING.md) · [Escalabilidade](docs/SCALING.md) · [Contribuição](CONTRIBUTING.md) · [Política de segurança](.github/SECURITY.md) · [Segurança do CIS](docs/SECURITY.md) · [API](docs/API.md) · [Integrações](docs/INTEGRATIONS.md) · [Metodologia do indicador](docs/SECURITY_SCORE.md) · [Design system](docs/DESIGN_SYSTEM.md) · [Roadmap](docs/ROADMAP.md) · [Validação](docs/VALIDATION.md) · [Status do desenvolvimento](DEVELOPMENT_STATUS.md) · [Instruções para agentes](AGENTS.md)

## Avisos

Use somente em código próprio ou com autorização. Serviço monousuário: mantenha em 127.0.0.1 (sem autenticação/RBAC nesta versão). Gravidade de regras próprias é heurística; CVSS só é exibido quando vem de fonte verificável. Falsos positivos e negativos são esperados; todo achado inicia como *Revisão necessária*.

<!-- CIS:SHOWCASE:START -->
## 📸 O CIS em uso

> Capturas e vídeo gerados automaticamente a cada push pela action `showcase.yml`.

https://github.com/ViniciusKanh/CIS-CODE_INSPECTOR_SECURITY/raw/main/docs/media/walkthrough.webm

<table>
<tr>
<td width="50%"><img src="docs/media/command-center.png" alt="Command Center — postura de segurança consolidada"><br><sub>Command Center — postura de segurança consolidada</sub></td>
<td width="50%"><img src="docs/media/project-registry.png" alt="Project Registry — projetos auditados"><br><sub>Project Registry — projetos auditados</sub></td>
</tr>
<tr>
<td width="50%"><img src="docs/media/new-scan.png" alt="New Security Scan — assistente de auditoria"><br><sub>New Security Scan — assistente de auditoria</sub></td>
<td width="50%"><img src="docs/media/agent-operations.png" alt="Agent Operations — orquestração dos agentes"><br><sub>Agent Operations — orquestração dos agentes</sub></td>
</tr>
<tr>
<td width="50%"><img src="docs/media/vulnerabilities.png" alt="Vulnerability Explorer — achados classificados"><br><sub>Vulnerability Explorer — achados classificados</sub></td>
<td width="50%"><img src="docs/media/attack-paths.png" alt="Attack Paths — caminhos de ataque por evidências"><br><sub>Attack Paths — caminhos de ataque por evidências</sub></td>
</tr>
<tr>
<td width="50%"><img src="docs/media/settings.png" alt="Configurações — provedores de IA e modelos"><br><sub>Configurações — provedores de IA e modelos</sub></td>
<td width="50%"><img src="docs/media/admin.png" alt="Painel Admin — contas, IA, Turso e marca"><br><sub>Painel Admin — contas, IA, Turso e marca</sub></td>
</tr>
</table>
<!-- CIS:SHOWCASE:END -->
