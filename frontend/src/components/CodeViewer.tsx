// Editor somente leitura com destaque das linhas afetadas por achados.
import { useEffect, useRef } from 'react'
import Editor, { type OnMount } from '@monaco-editor/react'
import './monaco-setup'
import { SEV_COLOR } from '../lib/format'

const LANG: Record<string, string> = {
  py: 'python', js: 'javascript', jsx: 'javascript', mjs: 'javascript', cjs: 'javascript', ts: 'typescript', tsx: 'typescript', json: 'json', yml: 'yaml', yaml: 'yaml',
  md: 'markdown', html: 'html', htm: 'html', css: 'css', sql: 'sql', sh: 'shell', bash: 'shell', go: 'go', java: 'java', rb: 'ruby', php: 'php', cs: 'csharp',
  rs: 'rust', tf: 'hcl', hcl: 'hcl', xml: 'xml', toml: 'ini', ini: 'ini', ps1: 'powershell', kt: 'kotlin', vue: 'html',
}

export function languageFor(path: string) {
  const name = path.split('/').pop() || ''
  if (name.startsWith('Dockerfile')) return 'dockerfile'
  if (name.startsWith('.env')) return 'ini'
  return LANG[name.split('.').pop()?.toLowerCase() || ''] || 'plaintext'
}

export type Marker = { line: number; endLine?: number; severity: string; title: string; id?: string }

export default function CodeViewer({ path, content, markers = [], focusLine, height = '62vh', onMarkerClick }: {
  path: string; content: string; markers?: Marker[]; focusLine?: number; height?: string | number; onMarkerClick?: (m: Marker) => void
}) {
  const editorRef = useRef<any>(null)
  const decoRef = useRef<any>(null)
  const styleId = 'cis-monaco-sev'

  useEffect(() => {
    if (document.getElementById(styleId)) return
    const style = document.createElement('style')
    style.id = styleId
    style.textContent = Object.entries(SEV_COLOR).map(([s, c]) =>
      `.cis-line-${s}{background:${c}1f;border-left:2px solid ${c}}.cis-glyph-${s}{background:${c};border-radius:50%;margin-left:6px;width:8px!important;height:8px!important;margin-top:6px}`).join('')
    document.head.appendChild(style)
  }, [])

  const apply = () => {
    const ed = editorRef.current
    if (!ed) return
    const decos = markers.map((m) => ({
      range: { startLineNumber: m.line, startColumn: 1, endLineNumber: m.endLine || m.line, endColumn: 1 },
      options: { isWholeLine: true, className: `cis-line-${m.severity}`, glyphMarginClassName: `cis-glyph-${m.severity}`, glyphMarginHoverMessage: { value: `**${m.severity}** · ${m.title}` }, hoverMessage: { value: `**${m.severity}** · ${m.title}` } },
    }))
    if (decoRef.current) decoRef.current.clear()
    decoRef.current = ed.createDecorationsCollection(decos)
    if (focusLine) { ed.revealLineInCenter(focusLine); ed.setPosition({ lineNumber: focusLine, column: 1 }) }
  }

  const onMount: OnMount = (ed) => {
    editorRef.current = ed
    apply()
    ed.onMouseDown((e: any) => {
      const line = e.target?.position?.lineNumber
      if (!line || !onMarkerClick) return
      if (e.target.type === 2 /* GUTTER_GLYPH_MARGIN */) {
        const m = markers.find((x) => line >= x.line && line <= (x.endLine || x.line))
        if (m) onMarkerClick(m)
      }
    })
  }

  // eslint-disable-next-line react-hooks/exhaustive-deps
  useEffect(apply, [markers, focusLine, content])

  return (
    <div className="overflow-hidden rounded-xl border border-line">
      <Editor height={height} path={path} value={content} language={languageFor(path)} theme="cis-dark" onMount={onMount}
        loading={<div className="p-4 text-sm text-muted">Carregando editor…</div>}
        options={{ readOnly: true, domReadOnly: true, minimap: { enabled: false }, glyphMargin: true, fontSize: 12.5, fontFamily: 'JetBrains Mono, Consolas, monospace',
          scrollBeyondLastLine: false, renderWhitespace: 'none', lineNumbersMinChars: 4, wordWrap: 'off', automaticLayout: true, contextmenu: false, links: false, stickyScroll: { enabled: false } }} />
    </div>
  )
}
