# CIS — imagem local endurecida (usuário não-root, sem ferramentas de build no runtime).
# Etapa 1: build do frontend React.
FROM node:22-alpine AS web
WORKDIR /web
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund --ignore-scripts
COPY frontend/ ./
RUN npm run build

# Etapa 2: runtime Python.
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 CIS_DATA_DIR=/data
WORKDIR /app
COPY requirements.txt ./
COPY scripts/ scripts/
RUN pip install --no-cache-dir -r requirements.txt && useradd --uid 10001 --no-create-home cis && mkdir -p /data && chown cis /data
# Scanners provisionados na imagem (pip fixado + binários com SHA-256 fixado). Ajuste com --build-arg CIS_TOOLS="...".
ARG CIS_TOOLS="bandit semgrep gitleaks osv-scanner pip-audit"
RUN python scripts/install_tools.py --only ${CIS_TOOLS} && rm -rf /root/.cache
COPY backend/ backend/
COPY rules/ rules/
COPY frontend-legacy/ frontend-legacy/
COPY --from=web /web/dist frontend/dist
USER 10001:10001
EXPOSE 8000
# Dentro do container o bind em 0.0.0.0 é necessário; a publicação fica restrita a 127.0.0.1 no compose.
CMD ["python", "-m", "uvicorn", "cis.api:app", "--app-dir", "backend", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips", "127.0.0.1"]
