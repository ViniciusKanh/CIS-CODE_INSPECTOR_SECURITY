# Integrações — scanners e provedores de IA

## Princípios

- Ferramenta ausente = **indisponível** na cobertura; nunca há resultado simulado.
- Execução sem shell, ambiente mínimo, timeout (`CIS_TOOL_TIMEOUT`), limite de saída, HOME/TMP descartáveis.
- Configurações das ferramentas presentes no alvo são removidas da cópia temporária antes da execução.
- Ferramentas de rede só executam com *Privacidade › Permitir rede* **e** opção explícita da auditoria; ferramentas offline recebem proxy inválido (bloqueio best-effort).
- Paths reportados fora do escopo são descartados; mensagens são mascaradas e truncadas.

## Scanners

| Ferramenta | Tipo | Comando (resumo) | Rede | Licença | Validação nesta entrega |
|---|---|---|---|---|---|
| Semgrep | SAST | `semgrep scan --config rules/semgrep.yml --json --metrics=off --disable-version-check` | não (regras locais) | LGPL-2.1 (CLI) | Execução real (1.189.0) + normalizador |
| Bandit | SAST Python | `bandit -r . -f json --exit-zero` | não | Apache-2.0 | Execução real (1.9.4) + normalizador |
| Gitleaks | Segredos | `gitleaks dir . --redact --report-format json` (≥ 8.19; `detect --no-git` em versões antigas) | não | MIT | Execução real (8.24.3), teste de regressão contra `.gitleaks.toml` malicioso |
| OSV-Scanner | SCA | `osv-scanner scan source -r --format json .` (v2; v1 compatível) | sim | Apache-2.0 | Normalizador testado com saída no formato oficial |
| Trivy | SCA/IaC/segredos | `trivy fs --scanners vuln,misconfig,secret --format json` | sim (banco) | Apache-2.0 | Normalizador testado |
| Checkov | IaC | `checkov -d . -o json --compact --skip-download --soft-fail` | não | Apache-2.0 | Normalizador testado (saída lista/objeto) |
| npm audit | SCA npm | em diretório isolado com `package.json` + `package-lock.json`, `--package-lock-only --ignore-scripts --registry=https://registry.npmjs.org/` | sim | Artistic-2.0 | Normalizador testado |
| pip-audit | SCA Python | `pip-audit -r requirements.txt --no-deps --disable-pip -f json` (nada é instalado) | sim | Apache-2.0 | Normalizador testado |
| CodeQL | SAST fluxo | — | — | Termos GitHub (restritos) | **Não integrado**: linguagens compiladas exigem build (execução do alvo) e a licença restringe uso fora de OSS/GHAS |
| SonarQube | Qualidade | — | sim | LGPL-3.0/comercial | **Não integrado**: planejado como importação via API de um servidor existente |
| OWASP ZAP | DAST | — | sim | Apache-2.0 | **Não executado**: separado da análise estática; exige ambiente autorizado e escopo |

## OSV API (nativa)

`POST https://api.osv.dev/v1/querybatch` com nome/versão/ecossistema das dependências **com versão fixada**, seguido de `GET /v1/vulns/{id}` (até 300). Gravidade: CVSS v3 calculado do vetor quando disponível; senão a severidade declarada pela base (GHSA); senão MEDIUM com `severity_basis=unknown`. Sem redirecionamentos, resposta limitada a 8 MiB.

## Provedores de IA (opcionais)

| Provedor | Endpoint | Chave |
|---|---|---|
| Ollama | `http://127.0.0.1:11434/api/chat` (loopback obrigatório) | — |
| OpenAI | `https://api.openai.com/v1/chat/completions` | `OPENAI_API_KEY` ou keyring |
| Groq | `https://api.groq.com/openai/v1/chat/completions` | `GROQ_API_KEY` ou keyring |
| Gemini | `https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent` (chave em cabeçalho) | `GEMINI_API_KEY` ou keyring |

Uso: somente Security Copilot (e teste de conexão). Limites de tokens por requisição e por 24 h; uso registrado em `ai_usage` (estimado quando o provedor não informa). Integrações remotas não foram testadas contra os serviços reais nesta entrega (sem credenciais); o fluxo é coberto por testes com provedor simulado no nível da função `chat`.

## GitHub

- Público: snapshot via `api.github.com/repos/{o}/{r}/zipball/{ref}`; commit detectado pelo nome da pasta raiz.
- Privado: `CIS_GITHUB_TOKEN` (somente leitura), enviado apenas ao `api.github.com` (não reenviado em redirecionamentos).
- Webhook: `CIS_GITHUB_WEBHOOK_SECRET`; eventos `push` e `pull_request` (opened/synchronize/reopened) disparam auditoria do commit para projetos com automação habilitada. GitHub App: planejado.
