# Modelagem de ameaças e caminhos de ataque

O CIS produz um diagnóstico no ponto de vista do atacante **sem executar ataques**. Tudo é derivado de evidência estática e é rastreável até arquivo/linha.

## O que é e o que não é

- **É:** análise de caminhos de ataque (attack paths), rastreamento de dados (taint), classificação STRIDE e avaliação de exposição. Ajuda a priorizar correções e a comunicar risco.
- **Não é:** intrusão ativa, exploração, geração de exploits/payloads ou teste dinâmico (DAST). O CIS não ataca sistemas. Teste dinâmico só deve ser feito em ambiente e escopo **autorizados** por você, com ferramenta apropriada (ex.: OWASP ZAP), fora do fluxo estático.

## Rastreamento de dados (taint) — `taint.py`

Análise intraprocedural da AST Python: identifica **fontes** controladas pelo usuário (`request.*`, `input()`, `sys.argv`, parâmetros de handlers de rota) e verifica se alcançam um **sink** perigoso sem passar por **sanitizador** (`int()`, `shlex.quote`, `html.escape`, `secure_filename`, `os.path.basename`, …).

Sinks: execução dinâmica (`eval`/`exec`), comando de SO (`os.system`/`os.popen`), SQL (`.execute`/`.raw`), desserialização (`pickle.loads`/`yaml.load`), SSTI (`render_template_string`), path traversal (`open`/`send_file`) e SSRF (clientes HTTP).

Efeito nos achados:
- Um achado de injeção cujo ponto é alcançado por fluxo confirmado sobe para **confiança alta** e recebe o campo `taint` (origem, variável, sink).
- Fluxos que nenhuma regra por nó cobria viram achados próprios — ex.: `CIS-PY-020` (path traversal, CWE-22).

Limitações: é intraprocedural (não segue chamadas entre funções), não resolve aliases complexos e cobre Python. Ausência de fluxo não prova segurança.

## Caminhos de ataque — `threat.py`

Cada caminho encadeia evidências em etapas (Exposição → Entrada maliciosa → Execução/Acesso → Impacto):

1. **Fluxo confirmado** — taint fonte→sink, ligado ao handler de rota que o contém; o mais forte (explorabilidade alta).
2. **Exposição** — rota mutável sem controle de acesso visível concentrando achados sérios.
3. **Habilitadores** — credenciais expostas que dão acesso direto.

Cada caminho traz gravidade, STRIDE, pré-condições, impacto, componentes afetados e os IDs dos achados que o sustentam. A classificação de exposição (`crítico`/`alto`/`moderado`/`baixo`) considera caminhos críticos e sem autenticação.

## IA assistida (opcional) — `ai.py`

Dois recursos opt-in, com as mesmas travas de privacidade do Copilot (metadados por padrão, código mascarado só com permissão, citações verificadas, limite de tokens, uso registrado):

- **Narrativa de ataque** (`/api/ai/analysis` kind=`narrative`): a IA redige o diagnóstico ofensivo sobre os caminhos já derivados. O prompt é explícito: modo defensivo/analítico, **sem exploits nem passo a passo operacional de exploração**; foco em risco e priorização.
- **Triagem assistida** (kind=`triage`): a IA sugere verdadeiro/falso-positivo por achado, com justificativa. É sugestão — **a mudança de estado continua sendo decisão humana**.

A IA nunca é a única fonte de um achado e nunca executa ações.

## Onde ver

- Tela **Attack Paths** (`/threat`): resumo, caminhos priorizados, STRIDE, exposição e o botão de diagnóstico por IA.
- Relatório **Caminhos de ataque** (`kind=threat`) em Markdown/HTML/JSON.
- Security Copilot responde "quais os caminhos de ataque" a partir do mesmo modelo.
- Endpoint determinístico: `GET /api/audits/{id}/threat`.
