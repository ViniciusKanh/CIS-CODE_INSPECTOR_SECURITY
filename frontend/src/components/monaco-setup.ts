// Monaco empacotado localmente (sem CDN, compatível com a CSP do CIS).
// Núcleo do editor + realce de sintaxe, sem serviços de linguagem (visualização somente leitura).
// @ts-ignore — módulo JS gerado (scripts/gen-monaco-lite.py)
import * as monacoLite from './monaco-lite.js'
import { loader } from '@monaco-editor/react'
import EditorWorker from 'monaco-editor/editor/editor.worker?worker'

const monaco: any = monacoLite
;(self as any).MonacoEnvironment = { getWorker: () => new EditorWorker() }

monaco.editor.defineTheme('cis-dark', {
  base: 'vs-dark',
  inherit: true,
  rules: [
    { token: 'comment', foreground: '64748B', fontStyle: 'italic' },
    { token: 'keyword', foreground: 'A78BFA' },
    { token: 'string', foreground: '00E5A0' },
    { token: 'number', foreground: 'FACC15' },
    { token: 'type', foreground: '38BDF8' },
  ],
  colors: {
    'editor.background': '#070B14',
    'editor.lineHighlightBackground': '#0D1424',
    'editorLineNumber.foreground': '#3B4C68',
    'editorLineNumber.activeForeground': '#94A3B8',
    'editorGutter.background': '#070B14',
    'editor.selectionBackground': '#1E3A5F',
    'editorIndentGuide.background1': '#131D30',
    'scrollbarSlider.background': '#23324999',
  },
})

loader.config({ monaco })
export { monaco }
