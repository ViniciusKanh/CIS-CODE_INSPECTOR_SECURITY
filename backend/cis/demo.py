"""Modo demonstração: projetos sintéticos auditados pelo motor real no workspace ``demo``.

Os projetos abaixo são fictícios, com vulnerabilidades plantadas e credenciais
falsas (incluindo a chave de exemplo pública da documentação AWS). Os resultados
são produzidos pelo pipeline real do CIS, mas ficam no banco ``demo.db``,
fisicamente separado do workspace real, e são sinalizados em toda a interface.
"""
import io
import zipfile
from pathlib import Path
from uuid import uuid4

from . import config, store

SHOP_V1 = {
    'app.py': '''"""Loja Exemplo — aplicação SINTÉTICA para demonstração do CIS. Não utilize."""
import hashlib
import pickle
import sqlite3
import subprocess

import requests
import yaml
from flask import Flask, request, render_template_string

app = Flask(__name__)
app.config["SESSION_COOKIE_SECURE"] = False
SECRET_KEY = "cis-demo-synthetic-flask-secret-0001"


@app.route("/search")
def search():
    term = request.args.get("q", "")
    db = sqlite3.connect("shop.db")
    rows = db.execute(f"SELECT id, name FROM products WHERE name LIKE '%{term}%'").fetchall()
    template = "<h1>Resultados para " + term + "</h1>"
    return render_template_string(template, rows=rows)


@app.route("/admin/users/<int:user_id>", methods=["DELETE"])
def delete_user(user_id):
    db = sqlite3.connect("shop.db")
    db.execute("DELETE FROM users WHERE id = ?", (user_id,))
    return {"deleted": user_id}


@app.route("/cart/import", methods=["POST"])
def import_cart():
    cart = pickle.loads(request.data)
    return {"items": len(cart)}


def ping(host):
    return subprocess.run(f"ping -c 1 {host}", shell=True, capture_output=True)


def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()


def load_config(path):
    with open(path) as fh:
        return yaml.load(fh)


def fetch_partner(url):
    return requests.get(url, verify=False, timeout=5)


def login(user, password):
    print(f"login attempt user={user} password={password}")
    try:
        return user == "admin"
    except:
        return False


if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)
''',
    'assistant.py': '''"""Assistente com LLM — SINTÉTICO."""
from openai import OpenAI

client = OpenAI()


def answer(request):
    prompt = f"Você é o atendente da loja. Responda: {request.json['message']}"
    response = client.chat.completions.create(model="gpt-4o-mini", messages=[{"role": "user", "content": prompt}])
    result = response.choices[0].message.content
    return eval(result) if result.startswith("{") else result
''',
    'settings.py': '''AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
DATABASE_URL = "postgres://shop:demo-synthetic-password@db:5432/shop"
CORS_ALLOW_ALL_ORIGINS = True
# TODO: revisar autenticação do painel admin antes do lançamento
''',
    '.env': 'STRIPE_SECRET_KEY=sk_test_cis_demo_synthetic_value_000000\nDEBUG=1\n',
    'requirements.txt': 'flask==2.0.1\nrequests==2.19.0\npyyaml==5.3\njinja2==2.11.2\nopenai\n',
    'Dockerfile': 'FROM python:latest\nADD https://example.org/tools/installer.sh /tmp/installer.sh\nRUN curl -fsSL https://example.org/setup.sh | sh\nCOPY . /app\nWORKDIR /app\nRUN pip install -r requirements.txt\nCMD ["python", "app.py"]\n',
    'docker-compose.yml': 'services:\n  web:\n    build: .\n    privileged: true\n    ports:\n      - "5000:5000"\n  db:\n    image: postgres:16\n',
    'tests/test_app.py': 'def test_placeholder():\n    password = "test-fixture-password-123"\n    assert password\n',
}

SHOP_V2 = dict(SHOP_V1)
SHOP_V2['app.py'] = SHOP_V1['app.py'].replace('return yaml.load(fh)', 'return yaml.safe_load(fh)').replace('verify=False, timeout=5', 'timeout=5') \
    .replace('app.config["SESSION_COOKIE_SECURE"] = False', 'app.config["SESSION_COOKIE_SECURE"] = True') + '''

@app.route("/export", methods=["POST"])
def export_orders():
    return {"status": "queued"}
'''

PORTAL = {
    'package.json': '{\n  "name": "portal-sintetico",\n  "version": "1.0.0",\n  "dependencies": {\n    "express": "4.17.1",\n    "jsonwebtoken": "8.5.1",\n    "mongoose": "5.9.0",\n    "cors": "2.8.5",\n    "react": "17.0.2"\n  },\n  "devDependencies": {\n    "vite": "4.0.0"\n  }\n}\n',
    'server/index.js': '''// Portal SINTÉTICO para demonstração do CIS.
const express = require("express");
const cors = require("cors");
const jwt = require("jsonwebtoken");
const { exec } = require("child_process");
const db = require("./db");

const app = express();
app.use(cors({ origin: "*" }));
app.use(express.json());

app.get("/api/profile", (req, res) => {
  const claims = jwt.decode(req.headers.authorization, { algorithms: ["none"] });
  res.json(claims);
});

app.post("/api/reports", (req, res) => {
  exec(`generate-report --name ${req.body.name}`, (err, out) => res.send(out));
});

app.post("/api/orders", requireAuth, async (req, res) => {
  const rows = await db.query(`SELECT * FROM orders WHERE customer = '${req.body.customer}'`);
  res.json(rows);
});

app.put("/api/settings", (req, res) => {
  const resetToken = Math.random().toString(36).slice(2);
  console.log("settings updated with token", resetToken);
  res.json({ ok: true, formula: eval(req.body.expression) });
});

app.listen(3000, "0.0.0.0");
''',
    # Token sintético montado em tempo de execução para não acionar secret scanning no repositório do CIS.
    'server/db.js': '''const mongoose = require("mongoose");
const API_TOKEN = "''' + 'ghp' + '_CISDEMOsyntheticTokenNotReal0000000000' + '''";
module.exports = { query: async (sql) => [], find: (q) => mongoose.model("x").find({ $where: q }) };
''',
    'web/src/Comments.jsx': '''export function Comments({ html }) {
  return <div dangerouslySetInnerHTML={{ __html: html }} />;
}
export function renderBanner(el, text) {
  el.innerHTML = text;
}
''',
    'web/src/api.js': 'export const API = "https://api.portal-sintetico.example.net/v1";\nexport const fetchOrders = () => fetch(`${API}/orders`);\n',
    'k8s/deployment.yaml': 'apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n      hostNetwork: true\n      containers:\n        - name: portal\n          image: portal:latest\n          securityContext:\n            allowPrivilegeEscalation: true\n            runAsUser: 0\n',
    'infra/main.tf': 'resource "aws_security_group" "web" {\n  ingress {\n    from_port   = 22\n    to_port     = 22\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\nresource "aws_s3_bucket_acl" "assets" {\n  acl = "public-read"\n}\n',
}

PROJECTS = [
    ('Loja Exemplo (sintético)', 'Aplicação Flask fictícia com vulnerabilidades plantadas para demonstração.', [('v1.0', SHOP_V1), ('v1.1', SHOP_V2)], 'deep'),
    ('Portal Node (sintético)', 'API Express + frontend React fictícios, com IaC.', [('main', PORTAL)], 'standard'),
]


def _zip(files: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w', zipfile.ZIP_DEFLATED) as z:
        for name, content in files.items():
            z.writestr(f'projeto/{name}', content)
    return buf.getvalue()


def seed(submit):
    """Recria o workspace demo e enfileira as auditorias sintéticas. Retorna IDs criados."""
    db = store.db_path('demo')
    for suffix in ('', '-wal', '-shm'):
        Path(str(db) + suffix).unlink(missing_ok=True)
    import shutil
    shutil.rmtree(store.data_dir() / 'snapshots' / 'demo', ignore_errors=True)
    store.init('demo')
    created = []
    inbox = store.data_dir() / 'inbox'
    inbox.mkdir(parents=True, exist_ok=True)
    for name, desc, versions, profile in PROJECTS:
        project = store.create_project(name, 'zip', '', desc, owner='demo', tags=['demonstração', 'sintético'], ws='demo')
        for ref, files in versions:
            aid = uuid4().hex
            path = inbox / f'{aid}.zip'
            path.write_bytes(_zip(files))
            store.create(aid, f'{name} @ {ref}', 'zip', project['id'], ref, profile, {'profile': profile}, 'demo', ws='demo')
            submit({'audit_id': aid, 'ws': 'demo', 'kind': 'zip', 'upload': str(path), 'source': name, 'ref': ref, 'options': {'profile': profile}})
            created.append(aid)
    return created


def demo_zip() -> bytes:
    """ZIP sintético para testes manuais (o mesmo da Loja Exemplo v1.0)."""
    return _zip(SHOP_V1)


__all__ = ['seed', 'demo_zip', 'config']
