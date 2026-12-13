"""Registro dos agentes especializados e perfis de auditoria.

Os agentes do CIS são componentes do pipeline com responsabilidades, ferramentas e
limites definidos. Nesta versão todos os agentes de detecção são determinísticos;
a IA é opcional e atua apenas em síntese/explicação (Security Copilot), nunca como
única fonte de um achado. O campo ``implementation`` informa honestamente o nível:
- ``deterministic``: implementado por regras/ferramentas verificáveis;
- ``partial``: cobertura heurística limitada (documentada em ``limitations``);
- ``ai_optional``: funciona sem IA; usa provedor configurado quando autorizado.
"""

AGENTS = [
    {'id': 'orchestrator', 'name': 'Orchestrator', 'specialty': 'Planejamento e coordenação', 'implementation': 'deterministic',
     'objective': 'Planejar a auditoria conforme o perfil, acionar agentes e scanners e consolidar a execução.',
     'description': 'Define etapas, ordem e limites; registra eventos rastreáveis e cobertura.', 'tools': ['pipeline CIS'],
     'limitations': 'Plano fixo por perfil; não há replanejamento adaptativo por IA.'},
    {'id': 'static', 'name': 'Static Code Inspector', 'specialty': 'Análise estática de código', 'implementation': 'deterministic',
     'objective': 'Detectar padrões inseguros em código-fonte (injeção, execução dinâmica, desserialização, XSS).',
     'description': 'AST Python e regras textuais multilinguagem; integra Semgrep e Bandit quando instalados.', 'tools': ['cis-static', 'semgrep', 'bandit'],
     'limitations': 'Sem análise interprocedural de fluxo de dados; padrões textuais podem gerar falsos positivos.'},
    {'id': 'authn', 'name': 'Authentication Inspector', 'specialty': 'Autenticação e sessões', 'implementation': 'partial',
     'objective': 'Identificar JWT sem verificação, hashing fraco de senhas, cookies inseguros e PRNG previsível.',
     'description': 'Regras CIS-AUTH-*, CIS-CRY-002.', 'tools': ['cis-static'], 'limitations': 'Não valida fluxos completos de login/MFA nem configuração do provedor de identidade.'},
    {'id': 'authz', 'name': 'Authorization Inspector', 'specialty': 'Permissões e controle de acesso', 'implementation': 'partial',
     'objective': 'Inventariar rotas e apontar endpoints mutáveis sem controle de acesso visível.', 'description': 'Regra CIS-AUTHZ-001 (FastAPI/Flask/Express).',
     'tools': ['cis-static'], 'limitations': 'Heurística de declaração; middlewares globais e checagens internas (IDOR) não são comprovados.'},
    {'id': 'api', 'name': 'API Security Inspector', 'specialty': 'Segurança de endpoints', 'implementation': 'partial',
     'objective': 'Verificar CORS, debug, TLS, SSRF e exposição de serviços.', 'description': 'Regras CIS-API-*, CIS-TLS-001, CIS-PY-008.', 'tools': ['cis-static'],
     'limitations': 'Sem testes dinâmicos (DAST); rate limiting e validação de esquema não avaliados.'},
    {'id': 'db', 'name': 'Database Inspector', 'specialty': 'Segurança de bancos de dados', 'implementation': 'partial',
     'objective': 'Detectar SQL/NoSQL injection e construção dinâmica de consultas.', 'description': 'Regras CIS-PY-004, CIS-DB-*.', 'tools': ['cis-static', 'semgrep'],
     'limitations': 'Não analisa permissões de usuários do banco nem migrações.'},
    {'id': 'deps', 'name': 'Dependency Inspector', 'specialty': 'Dependências, CVEs e cadeia de suprimentos', 'implementation': 'deterministic',
     'objective': 'Inventariar dependências, gerar SBOM e correlacionar vulnerabilidades conhecidas em fontes verificáveis.',
     'description': 'Parsers de manifestos/lockfiles; OSV API (opt-in de rede); osv-scanner, npm audit, pip-audit, Trivy.', 'tools': ['cis-deps', 'osv-api', 'osv-scanner', 'npm-audit', 'pip-audit', 'trivy'],
     'limitations': 'Versões não fixadas não são consultadas; alcance (reachability) do código vulnerável não é avaliado.'},
    {'id': 'secrets', 'name': 'Secrets Inspector', 'specialty': 'Credenciais e informações sensíveis', 'implementation': 'deterministic',
     'objective': 'Identificar credenciais expostas sem nunca armazenar ou testar seus valores.', 'description': 'Padrões de tokens, atribuições sensíveis, arquivos .env; Gitleaks com --redact.',
     'tools': ['cis-static', 'gitleaks', 'trivy'], 'limitations': 'Histórico Git não analisado (snapshot); segredos ofuscados podem não ser detectados.'},
    {'id': 'infra', 'name': 'Infrastructure Inspector', 'specialty': 'Docker, cloud e IaC', 'implementation': 'partial',
     'objective': 'Avaliar Dockerfiles, Compose, Kubernetes e Terraform.', 'description': 'Regras CIS-IAC-*; Checkov e Trivy quando instalados.', 'tools': ['cis-static', 'checkov', 'trivy'],
     'limitations': 'Sem avaliação do ambiente implantado; CIS Benchmarks não aplicados integralmente.'},
    {'id': 'arch', 'name': 'Architecture Inspector', 'specialty': 'Arquitetura e fluxos de dados', 'implementation': 'deterministic',
     'objective': 'Mapear componentes, fronteiras de confiança, pontos de entrada e acoplamento.', 'description': 'Imports, manifestos, URLs e rotas com evidência arquivo:linha.',
     'tools': ['cis-arch'], 'limitations': 'Relações sem evidência direta são marcadas como inferidas.'},
    {'id': 'privacy', 'name': 'Privacy Inspector', 'specialty': 'Privacidade e LGPD', 'implementation': 'partial',
     'objective': 'Identificar registro de dados pessoais/sensíveis e dados pessoais literais.', 'description': 'Regras CIS-PRIV-*.', 'tools': ['cis-static'],
     'limitations': 'Não mapeia bases legais, retenção ou fluxos de dados completos.'},
    {'id': 'ai', 'name': 'AI Security Inspector', 'specialty': 'Segurança de LLMs e agentes', 'implementation': 'partial',
     'objective': 'Detectar prompt injection estrutural, ferramentas perigosas e execução de saídas de modelos.', 'description': 'Regras CIS-AI-* (OWASP Top 10 for LLM Applications).',
     'tools': ['cis-static'], 'limitations': 'Não testa o comportamento do modelo; heurísticas de construção de prompt.'},
    {'id': 'quality', 'name': 'Quality Inspector', 'specialty': 'Qualidade e manutenibilidade', 'implementation': 'deterministic',
     'objective': 'Apontar exceções genéricas, funções extensas e pendências de segurança.', 'description': 'Regras CIS-QUAL-* e métricas de débito técnico.', 'tools': ['cis-static', 'cis-arch'],
     'limitations': 'Métricas estruturais simples; sem complexidade ciclomática completa.'},
    {'id': 'validator', 'name': 'Evidence Validator', 'specialty': 'Validação de evidências e falsos positivos', 'implementation': 'deterministic',
     'objective': 'Verificar arquivo/linha, contexto, corroboração entre ferramentas e indícios de falso positivo.',
     'description': 'Nunca confirma automaticamente: ajusta confiança e registra verificações; a confirmação é humana.', 'tools': ['cis-validator'],
     'limitations': 'Validação de existência e contexto; não prova explorabilidade.'},
    {'id': 'remediation', 'name': 'Remediation Advisor', 'specialty': 'Recomendações de correção', 'implementation': 'ai_optional',
     'objective': 'Priorizar correções e propor patches revisáveis com reinspeção.', 'description': 'Transformações determinísticas para regras suportadas; nenhuma alteração aplicada ao alvo.',
     'tools': ['cis-remediation'], 'limitations': 'Patches automáticos apenas para um subconjunto de regras.'},
    {'id': 'report', 'name': 'Report Generator', 'specialty': 'Consolidação dos resultados', 'implementation': 'deterministic',
     'objective': 'Gerar relatórios executivo, técnico, SARIF, CSV, SBOM e comparações.', 'description': 'Formatos JSON, Markdown, HTML (imprimível em PDF), CSV, SARIF 2.1.0 e CycloneDX 1.5.',
     'tools': ['cis-reports'], 'limitations': 'PDF via impressão do relatório HTML no navegador.'},
]
AGENT_NAMES = [a['name'] for a in AGENTS]
DETECTION_AGENTS = ['Static Code Inspector', 'Authentication Inspector', 'Authorization Inspector', 'API Security Inspector', 'Database Inspector',
                    'Dependency Inspector', 'Secrets Inspector', 'Infrastructure Inspector', 'Privacy Inspector', 'AI Security Inspector', 'Quality Inspector']
CORE = ['Orchestrator', 'Architecture Inspector', 'Evidence Validator', 'Remediation Advisor', 'Report Generator']
SCANNERS = ['semgrep', 'bandit', 'gitleaks', 'osv-scanner', 'trivy', 'checkov', 'npm-audit', 'pip-audit']

PROFILES = {
    'quick': {'name': 'Quick Scan', 'description': 'Triagem rápida: código, segredos e dependências (inventário).',
              'agents': ['Static Code Inspector', 'Secrets Inspector', 'Dependency Inspector'], 'scanners': ['gitleaks'], 'osv': False},
    'standard': {'name': 'Standard Scan', 'description': 'Todos os inspetores determinísticos e scanners locais disponíveis.',
                 'agents': DETECTION_AGENTS, 'scanners': ['semgrep', 'bandit', 'gitleaks', 'checkov'], 'osv': False},
    'deep': {'name': 'Deep Security Audit', 'description': 'Todos os inspetores e scanners, incluindo consultas de vulnerabilidades em rede (se autorizadas).',
             'agents': DETECTION_AGENTS, 'scanners': SCANNERS, 'osv': True},
    'architecture': {'name': 'Architecture Review', 'description': 'Mapa de componentes, superfície de ataque, acoplamento e qualidade.',
                     'agents': ['Authorization Inspector', 'API Security Inspector', 'Quality Inspector'], 'scanners': [], 'osv': False},
    'dependency': {'name': 'Dependency Audit', 'description': 'Inventário, SBOM e correlação de vulnerabilidades conhecidas.',
                   'agents': ['Dependency Inspector'], 'scanners': ['osv-scanner', 'npm-audit', 'pip-audit', 'trivy'], 'osv': True},
    'secrets': {'name': 'Secrets Audit', 'description': 'Credenciais expostas e arquivos de ambiente.', 'agents': ['Secrets Inspector'], 'scanners': ['gitleaks', 'trivy'], 'osv': False},
    'api': {'name': 'API Security Audit', 'description': 'Endpoints, autenticação, autorização, CORS, TLS e banco de dados.',
            'agents': ['API Security Inspector', 'Authentication Inspector', 'Authorization Inspector', 'Database Inspector', 'Secrets Inspector'], 'scanners': ['semgrep'], 'osv': False},
    'ai': {'name': 'AI Security Audit', 'description': 'Uso de LLMs, prompts, ferramentas de agentes e chaves de provedores.',
           'agents': ['AI Security Inspector', 'Secrets Inspector', 'Privacy Inspector'], 'scanners': ['gitleaks'], 'osv': False},
    'custom': {'name': 'Custom Scan', 'description': 'Seleção manual de agentes e scanners.', 'agents': DETECTION_AGENTS, 'scanners': [], 'osv': False},
}


def profile_plan(profile: str, agents=None, scanners=None):
    p = PROFILES.get(profile) or PROFILES['standard']
    chosen_agents = [a for a in (agents or p['agents']) if a in DETECTION_AGENTS]
    chosen_scanners = [s for s in (scanners if scanners is not None else p['scanners']) if s in SCANNERS]
    return {'profile': profile if profile in PROFILES else 'standard', 'name': p['name'], 'agents': CORE + chosen_agents, 'detection_agents': chosen_agents,
            'scanners': chosen_scanners, 'osv': p['osv']}


def inspect(root, profile='standard'):
    """Compatibilidade 0.1 (CLI/testes): executa o pipeline sem persistência."""
    from .engine import run_pipeline
    return run_pipeline(root, {'profile': profile})
