"""Cria um ZIP de demonstração sem executar qualquer conteúdo nele."""
from pathlib import Path
from zipfile import ZipFile
root = Path(__file__).resolve().parents[1]
with ZipFile(root / 'examples' / 'demo.zip', 'w') as z:
    z.writestr('demo/config.py', 'password = "synthetic-not-a-real-secret"\n')
    z.writestr('demo/app.py', 'import pickle\ndef decode(data):\n    return pickle.loads(data)\n')
    z.writestr('demo/package.json', '{"name":"cis-fixture","version":"0.0.0"}')
print('Criado: examples/demo.zip')
