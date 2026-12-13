# Segurança do próprio CIS

## Fronteiras de confiança

Código, nomes de arquivos, manifestos, ZIPs, configurações do alvo, saídas de scanners e texto de IA são **não confiáveis**. O CIS não executa scripts, builds, testes ou dependências do alvo e não usa conteúdo do alvo como instrução para modelos. O serviço é monousuário e local; não foi submetido a pentest independente.

| Ameaça | Controle implementado (0.2) | Limite / evolução |
|---|---|---|
| Zip Slip, links, nomes reservados | Validação de cada entrada: absolutos, `..`, `\`, `:`, caracteres de controle, nomes reservados do Windows, duplicatas case-insensitive, links e arquivos especiais rejeitados | Fuzzing do extrator |
| ZIP Bomb | Limites de tamanho declarado e real, número de entradas, razão de compressão por entrada (`CIS_MAX_COMPRESSION_RATIO`) e bytes escritos por entrada | — |
| SSRF | Allowlist de hosts por provedor (GitHub/GitLab/Bitbucket/OSV), HTTPS, redirecionamentos restritos ou bloqueados, sem proxy do sistema por padrão, Ollama restrito a loopback | Firewall de saída no host |
| Path traversal na API | IDs validados (hex) antes de compor caminhos; leitura do snapshot confinada via `resolve()`; links ignorados | — |
| Execução de código | Nenhuma importação/execução do alvo; scanners via `subprocess` sem shell, ambiente mínimo, HOME/TMP descartáveis | Worker em container sem rede para scanners offline |
| Manipulação de scanners pelo alvo | Arquivos `.gitleaks.toml`, `.semgrepignore`, `.npmrc`, `trivy.yaml`, `.bandit` etc. são **removidos da cópia temporária** antes da execução (teste de regressão prova que um `.gitleaks.toml` malicioso deixaria de ocultar segredos); `npm audit` roda em diretório isolado só com `package.json`/lock | — |
| Command injection | Argumentos em lista, refs validadas por regex (sem `-` inicial nem `..`) | — |
| Exposição de credenciais | Valores nunca persistidos (achado, snippet, diff, logs, relatórios); mascaramento por padrões e por linha; Gitleaks com `--redact` e campos `Secret/Match` descartados; chaves de IA só em env/keyring | Criptografia do banco em repouso |
| Prompt injection | Copilot delimita dados da auditoria como não confiáveis; IA recebe metadados por padrão, trechos (mascarados) só com permissão; citações verificadas contra a auditoria; IA não gera achados nem executa ações | Avaliação adversarial contínua |
| Vazamento de código proprietário | Rede e envio de código à IA desativados por padrão; snapshot pode ser desativado (`retain_source`) | — |
| Acesso entre usuários | Monousuário; workspaces real/demo fisicamente separados | Autenticação, RBAC e isolamento por tenant antes de qualquer uso multiusuário |
| CSRF / DNS rebinding | TrustedHost, cabeçalho `X-CIS-Local` e verificação de `Origin` em escritas; webhook só com HMAC | Autenticação forte |
| XSS | React (escape padrão), markdown próprio sem HTML, CSP `script-src 'self'`, relatórios HTML com CSP `default-src 'none'`, CSV com neutralização de fórmulas | `style-src 'unsafe-inline'` necessário para Monaco/Recharts |
| Exaustão de recursos | Fila limitada, timeout por auditoria e por ferramenta, limite de saída das ferramentas, `RLIMIT_AS/CPU/FSIZE` (POSIX), limites de tokens de IA | Windows: sem rlimits (usar Docker) |
| Persistência indevida | Retenção configurável, exclusão de auditorias e snapshots, purge com confirmação textual | Exclusão no SQLite não garante apagamento físico |

## Restrições operacionais

- Vincule apenas a 127.0.0.1 (o `docker-compose.yml` publica somente em loopback). Qualquer processo local pode chamar a API.
- Restrinja permissões de `data/`; SQLite e snapshots não são criptografados.
- Use `CIS_GITHUB_TOKEN` somente com escopo de leitura.
- DAST (OWASP ZAP) não é executado: exige ambiente autorizado e escopo definido.

## Referências

OWASP Top 10 (2021), OWASP API Security Top 10 (2023), OWASP Top 10 for LLM Applications (2025), OWASP ASVS, MITRE CWE, FIRST CVSS v3.1, NIST SSDF (SP 800-218), LGPD (art. 46). Não há declaração de conformidade formal.
