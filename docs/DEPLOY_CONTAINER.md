# Deploy do CIS completo (100%) em container

A Vercel serve bem a **vitrine** (login, navegação, config de IA), mas o CIS **completo**
— scanners rodando, auditorias de verdade, workers e persistência — precisa de um container
com disco e processos reais. O `Dockerfile` já embute **todos os scanners**: semgrep, bandit,
gitleaks, osv-scanner, trivy, checkov, pip-audit e npm-audit.

Um único container serve a API **e** o frontend na mesma URL.

## Opção A — Railway (recomendado no grátis: tem volume persistente)

1. https://railway.app → New Project → **Deploy from GitHub repo** → selecione o CIS.
2. Railway detecta o `Dockerfile` e builda.
3. **Settings → Volumes** → adicione um volume montado em **`/data`** (persiste os dados em SQLite).
4. **Variables** → adicione:
   - `CIS_SECRET_KEY` = (gere com `python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"`)
   - `CIS_ADMIN_EMAIL` = seu e-mail
   - `CIS_ADMIN_PASSWORD` = uma senha forte
   - `GEMINI_API_KEY` = sua chave (opcional; também dá pra configurar no Painel Admin)
5. Railway expõe a porta via `$PORT` automaticamente (o Dockerfile já usa). Gere um domínio em **Settings → Networking → Generate Domain**.

Com volume em `/data`, não precisa de Turso — os dados ficam em SQLite no disco.

## Opção B — Render (Blueprint pronto)

1. https://render.com → New → **Blueprint** → aponte para o repositório (usa o `render.yaml`).
2. Preencha `CIS_ADMIN_EMAIL`, `CIS_ADMIN_PASSWORD`, `GEMINI_API_KEY` e, para persistência no grátis,
   `TURSO_DATABASE_URL` + `TURSO_AUTH_TOKEN` (o `render.yaml` já liga `CIS_ENABLE_TURSO=1`).
   - No plano **pago**, use o disco em `/data` (comentado no `render.yaml`) e remova o Turso.
3. Deploy. O `healthCheckPath` já é `/api/health`.

> Em container (processo único e persistente) o Turso via libSQL funciona bem — ao contrário do
> serverless. Se usar Turso, os dados persistem mesmo sem disco.

## Frontend na Vercel apontando para o container (opcional)

Se quiser manter o front na Vercel e só o backend no container:
- No build do front, defina `VITE_API_BASE=https://SEU-CONTAINER.up.railway.app` e rebuild.
- No container, inclua o domínio da Vercel em `CIS_ALLOWED_HOSTS` e configure CORS.
- Mais simples: deixe o próprio container servir o front (já faz isso) e use só a URL dele.

## Rodar local (100% na sua máquina, instantâneo)

Você já tem o código e o venv:
```powershell
python scripts\install_tools.py     # instala todos os scanners
# inicie o backend + frontend (veja start.ps1) e abra http://127.0.0.1:8000
```
Local roda o CIS completo offline, com todos os scanners e auditorias.
