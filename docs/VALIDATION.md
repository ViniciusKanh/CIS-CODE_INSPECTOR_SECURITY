# Validação das entregas 0.2.0, 0.3.0 e 0.4.0

Ambiente de desenvolvimento: Linux, Python 3.13, Node 22, Chrome (Playwright) para verificação visual. Data: 13/12/2026.

## 0.4.0 (13/12/2026) — diagnóstico profundo e IA de análise

| Execução | Resultado |
|---|---|
| `pytest -q` sem scanners | **95 passaram, 3 ignorados** (~10 s) |
| `pytest -q` com Semgrep, Bandit, Gitleaks, OSV-Scanner e pip-audit reais | **98 passaram** (~4 min 14 s) |
| Computador do usuário (Python 3.10, sem scanners) | **95 passaram, 3 ignorados** (~60 s) |
| `npm run build` (TypeScript strict) | Sem erros; `frontend/dist` sincronizado |
| Verificação visual da tela Attack Paths (demo) | Renderiza 6 caminhos, 5 com fluxo confirmado; sem erros de console |

Novos testes: rastreamento de dados (fontes, sinks, sanitizadores — `int()` remove o taint), construção de caminhos de ataque (classificação de exposição, encadeamento, atribuição da rota), path traversal derivado do fluxo (`CIS-PY-020`), intenção de ataque do Copilot e análise por IA (narrativa e triagem) com provedor simulado, confirmando que o prompt proíbe exploits e que o código não é enviado por padrão.

## 0.3.0 (13/12/2026)

| Execução | Resultado |
|---|---|
| `pytest -q` sem scanners (`CIS_INCLUDE_INTERPRETER_DIR=0 CIS_TOOLS_DIR=/nonexistent`) | **87 passaram, 3 ignorados** (~9 s) |
| `pytest -q` com Semgrep 1.189.0, Bandit 1.9.4, Gitleaks 8.30.0, OSV-Scanner 2.3.0, pip-audit 2.10.1 e npm detectados | **90 passaram** (~3 min 39 s) |
| Computador do usuário (Python 3.10, sem scanners) | **87 passaram, 3 ignorados** (~52 s) |
| `scripts/install_tools.py` | Gitleaks e OSV-Scanner baixados das releases oficiais com SHA-256 conferido; pip-audit instalado via pip |
| Gitleaks sobre o próprio repositório | Sem ocorrências (credenciais sintéticas de demo montadas em tempo de execução; chave de teste em `.gitleaksignore`) |
| Simulação de `git add -A` | 227 arquivos; nenhum `.venv`, banco, `data/`, `tools/bin` ou `node_modules` |

Novos testes: fila durável (sobrevive a reinício, worker sem batimento é encerrado), reserva exclusiva com 6 consumidores concorrentes sobre 20 auditorias, API sem worker embutido + worker separado, cancelamento na fila, limite de pendentes e busca de scanners no venv/`tools/bin`.

## Testes automatizados (0.2.0)

| Execução | Resultado |
|---|---|
| `pytest -q` sem scanners externos no PATH | **82 passaram, 3 ignorados** (os 3 exigem Bandit/Semgrep/Gitleaks instalados) — ~10 s, estável em execuções repetidas |
| `pytest -q` no computador do usuário (Linux VM, Python 3.10, sem scanners) | **82 passaram, 3 ignorados** (~49 s) |
| `pytest -q` com Semgrep 1.189.0, Bandit 1.9.4 e Gitleaks 8.24.3 no PATH | **85 passaram** — ~3 min 39 s (cada auditoria executa os scanners reais) |
| `npm run build` (TypeScript strict + Vite) | Sem erros |
| `python -m compileall backend` · `node --check frontend-legacy/app.js` | OK |

Os 22 testes da versão 0.1 continuam presentes. Dois foram adaptados ao novo contrato: `test_api.py` passou a usar a fixture de dados isolados (o atributo `api.DATA` deixou de existir) e `test_scan` verifica que o Dependency Inspector agora inventaria manifestos (antes `not_run`).

Cobertura funcional dos testes: migração de bancos 0.1 (achados no JSON do resultado são copiados para a tabela e resultados legados ganham indicador e campos padrão), isolamento real/demo, CRUD e validação de projetos, contrato completo do achado, mascaramento (achados, snippets, explorador, busca, diffs, relatórios), confinamento de caminhos, máquina de estados com justificativa, herança de decisões, comparação entre auditorias, fluxo de correção (proposta → reinspeção → aprovação → download), 7 combinações de relatório (incluindo SARIF e CycloneDX), neutralização de CSV injection, Copilot determinístico e com IA simulada (verificação de citações e não envio de código), validação de configurações (SSRF no Ollama, tipos), Security Gate, webhook com HMAC, agendamentos, arquivo individual, purge, SSE, cabeçalhos de segurança, worker em processo isolado real, normalizadores de 8 scanners, CVSS v3.1 com vetores de referência, parsers de dependências, ZIP Bomb, detecção de commit, URLs/refs de provedores, raízes locais, regras por agente, heurística de autorização, deduplicação, indicador, arquitetura e CLI com gate/SARIF.

## Execução real de scanners

Sobre o projeto sintético "Loja Exemplo": Semgrep (5 achados, 1,8 s), Bandit (12 achados, 0,2 s), Gitleaks (0 — a chave AWS de exemplo da documentação é ignorada pelo próprio Gitleaks); 7 achados corroborados entre ferramentas; nenhum valor de credencial presente no resultado.

Teste de sabotagem: com um `.gitleaks.toml` malicioso no alvo, o Gitleaks **não detecta** um token sintético quando a neutralização está desativada e **detecta** quando ativa (comportamento padrão do CIS). Coberto por teste de regressão.

## Verificação visual

As 18 telas foram abertas no Chrome com o workspace de demonstração: nenhum erro de console. Ajustes feitos a partir da inspeção: layout do grafo de agentes, arestas "animadas" (tracejadas) que confundiam com relações inferidas, sticky scroll do Monaco cobrindo a linha em foco, rótulos do gráfico de evolução, quebra de coluna CWE.

## Não validado nesta entrega

- Download real de GitHub/GitLab/Bitbucket (a rede do ambiente de desenvolvimento só permite registros de pacotes e GitHub releases; validação de URL e extração cobertas por testes).
- OSV API, OSV-Scanner, Trivy, Checkov, npm audit e pip-audit em execução real (normalizadores testados com saídas no formato oficial).
- Provedores de IA reais (Ollama, OpenAI, Groq, Gemini) — sem credenciais; fluxo testado com provedor simulado.
- Execução em Windows nativo: limites de recurso POSIX não se aplicam; recomenda-se Docker para isolamento forte.
- Testes de carga, acessibilidade completa (leitores de tela), pentest independente.

Esta validação não constitui declaração de segurança do CIS.
