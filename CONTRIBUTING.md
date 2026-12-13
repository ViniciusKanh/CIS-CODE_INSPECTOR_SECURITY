# Contribuindo com o CIS

Leia antes: [README](README.md), [AGENTS.md](AGENTS.md) (regras obrigatórias), [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) e [docs/SECURITY.md](docs/SECURITY.md).

## Ambiente

```bash
python -m venv .venv && . .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt
python scripts/install_tools.py                    # scanners opcionais (versões e hashes fixados)
pytest -q                                          # rápido sem scanners: CIS_INCLUDE_INTERPRETER_DIR=0 CIS_TOOLS_DIR=/nonexistent
cd frontend && npm ci && npm run dev               # UI em http://127.0.0.1:5173 (proxy para a API em :8000)
```

## Regras

- Comentários, documentação e mensagens de interface em português brasileiro.
- Nunca execute/instale código do alvo; nunca simule resultados de scanners; nunca persista segredos.
- Toda regra, adaptador ou endpoint novo vem com testes. Mudanças de esquema: nova função em `store.MIGRATIONS`.
- Dados fictícios só no workspace `demo`.
- Commits pequenos e descritivos; PRs precisam passar no CI (backend, frontend e autoauditoria).
