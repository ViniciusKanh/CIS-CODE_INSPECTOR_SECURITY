"""Gera src/components/monaco-lite.js a partir do editor.main.js do monaco-editor instalado."""
import re
from pathlib import Path
root = Path(__file__).resolve().parents[1]
src = (root / 'node_modules/monaco-editor/esm/vs/editor/editor.main.js').read_text().splitlines()
out = ['// GERADO por scripts/gen-monaco-lite.py — Monaco sem serviços de linguagem (somente realce de sintaxe).', '/* eslint-disable */']
for line in src:
    if 'languages/features/' in line or 'monaco-lsp-client' in line or line.startswith('export { index') or re.match(r'export \{ __src_languages_features', line):
        continue
    for a, b in (("from '../", "from 'monaco-esm/"), ("import '../", "import 'monaco-esm/"), ("from './", "from 'monaco-esm/editor/"), ("import './", "import 'monaco-esm/editor/")):
        line = line.replace(a, b)
    out.append(line)
(root / 'src/components/monaco-lite.js').write_text('\n'.join(out) + '\n')
