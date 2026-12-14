# CIS — imagem completa (100%): motor + todos os scanners + frontend servido junto.
# Roda em qualquer host de container (Render, Railway, Fly, VPS). Para persistência
# em planos grátis (sem disco), use Turso: defina CIS_ENABLE_TURSO=1 + TURSO_*.

# Etapa 1: build do frontend React.
FROM node:22-alpine AS web
WORKDIR /web
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund --ignore-scripts
COPY frontend/ ./
RUN npm run build

# Etapa 2: runtime Python com os scanners.
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 CIS_DATA_DIR=/data
WORKDIR /app

# Node (para npm-audit) e Trivy (binário oficial), além de utilitários mínimos.
ARG TRIVY_VERSION=0.58.1
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates curl git nodejs npm \
 && curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/v${TRIVY_VERSION}/contrib/install.sh \
        | sh -s -- -b /usr/local/bin v${TRIVY_VERSION} \
 && apt-get purge -y curl && apt-get autoremove -y \
 && rm -rf /var/lib/apt/lists/*

COPY requirements.txt ./
COPY scripts/ scripts/
# cryptography já está no requirements; libsql para Turso em container (opcional).
RUN pip install --no-cache-dir -r requirements.txt libsql-experimental \
 && useradd --uid 10001 --no-create-home cis && mkdir -p /data && chown cis /data

# Scanners provisionados na imagem (pip fixado + binários com SHA-256 fixado).
ARG CIS_TOOLS="bandit semgrep gitleaks osv-scanner pip-audit checkov"
RUN python scripts/install_tools.py --only ${CIS_TOOLS} && rm -rf /root/.cache

COPY backend/ backend/
COPY rules/ rules/
COPY --from=web /web/dist frontend/dist

# Padrões de container: workers rodam, cookie seguro (HTTPS do host), hosts comuns de PaaS.
ENV CIS_EMBEDDED_WORKER=1 \
    CIS_COOKIE_SECURE=1 \
    CIS_ALLOWED_HOSTS=localhost,127.0.0.1,*.onrender.com,*.up.railway.app,*.fly.dev \
    CIS_TOOLS_DIR=/app/tools/bin

RUN chown -R 10001:10001 /app
USER 10001:10001
EXPOSE 8000
# O host injeta a porta em $PORT (Render/Railway). Workers e auditorias rodam aqui.
CMD ["sh", "-c", "python -m uvicorn cis.api:app --app-dir backend --host 0.0.0.0 --port ${PORT:-8000} --proxy-headers --forwarded-allow-ips '*'"]
