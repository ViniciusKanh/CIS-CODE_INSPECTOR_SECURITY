import { useMemo, useState } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import { Braces, ChevronDown, ChevronRight, FileCode2, Folder, GitCompare, Lock, Search, Sparkles } from 'lucide-react'
import { api } from '../lib/api'
import { useApi } from '../lib/hooks'
import { SEV_COLOR, fmtDate, shortId } from '../lib/format'
import CodeViewer from '../components/CodeViewer'
import { DiffView } from '../components/DiffView'
import { AuditPicker, NoAudits, useAuditSelection } from '../components/AuditPicker'
import { Button, Empty, ErrorBox, Loading, Notice, PageHeader, Panel, Tabs, cx } from '../components/ui'

type TreeNode = { name: string; path: string; children: Map<string, TreeNode>; file?: any }

function buildTree(files: any[]) {
  const root: TreeNode = { name: '', path: '', children: new Map() }
  for (const f of files) {
    let node = root
    f.path.split('/').forEach((part: string, i: number, arr: string[]) => {
      const p = arr.slice(0, i + 1).join('/')
      if (!node.children.has(part)) node.children.set(part, { name: part, path: p, children: new Map() })
      node = node.children.get(part)!
      if (i === arr.length - 1) node.file = f
    })
  }
  return root
}

function Tree({ node, depth, selected, onOpen, open, toggle }: { node: TreeNode; depth: number; selected: string; onOpen: (p: string) => void; open: Set<string>; toggle: (p: string) => void }) {
  const entries = [...node.children.values()].sort((a, b) => (a.file ? 1 : 0) - (b.file ? 1 : 0) || a.name.localeCompare(b.name))
  return <>{entries.map((n) => n.file ? (
    <button key={n.path} onClick={() => onOpen(n.path)} style={{ paddingLeft: depth * 12 + 8 }}
      className={cx('flex w-full items-center gap-1.5 rounded-md py-1 pr-2 text-left text-[12.5px]', selected === n.path ? 'bg-cyber/10 text-cyber' : 'text-[#cbd5e1] hover:bg-ink-800')}>
      <FileCode2 size={13} className="shrink-0 text-dim" /><span className="truncate">{n.name}</span>
      {n.file.findings > 0 && <span className="mono ml-auto rounded px-1 text-[10px]" style={{ color: SEV_COLOR[n.file.max_severity], background: SEV_COLOR[n.file.max_severity] + '1f' }}>{n.file.findings}</span>}
    </button>
  ) : (
    <div key={n.path}>
      <button onClick={() => toggle(n.path)} style={{ paddingLeft: depth * 12 + 4 }} className="flex w-full items-center gap-1 rounded-md py-1 text-left text-[12.5px] text-muted hover:bg-ink-800">
        {open.has(n.path) ? <ChevronDown size={13} /> : <ChevronRight size={13} />}<Folder size={13} className="text-tech" />{n.name}
      </button>
      {open.has(n.path) && <Tree node={n} depth={depth + 1} selected={selected} onOpen={onOpen} open={open} toggle={toggle} />}
    </div>
  ))}</>
}

export default function CodeExplorer() {
  const { audits, selected: auditId, select, loading } = useAuditSelection()
  const [params, setParams] = useSearchParams()
  const navigate = useNavigate()
  const path = params.get('path') || ''
  const line = Number(params.get('line') || 0) || undefined
  const { data: files, error } = useApi<any>(auditId ? `/audits/${auditId}/files` : null, [auditId])
  const { data: file } = useApi<any>(auditId && path ? `/audits/${auditId}/file?path=${encodeURIComponent(path)}` : null, [auditId, path])
  const { data: audit } = useApi<any>(auditId ? `/audits/${auditId}` : null, [auditId])
  const [open, setOpen] = useState<Set<string>>(new Set())
  const [side, setSide] = useState<'symbols' | 'search' | 'deps' | 'compare'>('symbols')
  const [q, setQ] = useState('')
  const [hits, setHits] = useState<any>(null)
  const [base, setBase] = useState('')
  const [diff, setDiff] = useState<any>(null)
  const [err, setErr] = useState<string | null>(null)

  const tree = useMemo(() => buildTree(files?.files || []), [files])
  const openFile = (p: string, l?: number) => { const n = new URLSearchParams(params); n.set('path', p); if (l) n.set('line', String(l)); else n.delete('line'); setParams(n) }
  const toggle = (p: string) => setOpen((s) => { const n = new Set(s); n.has(p) ? n.delete(p) : n.add(p); return n })
  const modules = audit?.result?.architecture?.modules
  const imports = (modules?.edges || []).filter((e: any) => e.source === path).map((e: any) => e.target)
  const importedBy = (modules?.edges || []).filter((e: any) => e.target === path).map((e: any) => e.source)
  const sameProject = audits.filter((a) => a.id !== auditId && audit && a.project_id && a.project_id === audit.project_id)

  const search = async () => { setErr(null); try { setHits(await api(`/audits/${auditId}/search?q=${encodeURIComponent(q)}`)) } catch (e: any) { setErr(e.message) } }
  const compare = async () => { setErr(null); try { setDiff(await api(`/audits/${auditId}/diff?base=${base}&path=${encodeURIComponent(path)}`)) } catch (e: any) { setErr(e.message) } }

  if (!audits.length) return <><PageHeader eyebrow="08 / Code Intelligence Explorer" title="Explorador de código" /><NoAudits loading={loading} /></>
  return (
    <div>
      <PageHeader eyebrow="08 / Code Intelligence Explorer" title="Explorador de código" subtitle="Snapshot somente leitura retido pela auditoria. Linhas com possível credencial são mascaradas pelo servidor."
        actions={<AuditPicker audits={audits} selected={auditId} onSelect={(id) => { select(id); setHits(null); setDiff(null) }} />} />
      {error && <ErrorBox error={error} />}
      {files && (
        <div className="grid gap-4 xl:grid-cols-[260px_1fr_300px]">
          <Panel eyebrow={`${files.files.length} arquivos`} title="Árvore" pad={false}>
            <div className="max-h-[68vh] overflow-auto px-2 pb-3"><Tree node={tree} depth={0} selected={path} onOpen={(p) => openFile(p)} open={open} toggle={toggle} /></div>
            {files.skipped?.length > 0 && <div className="border-t border-line px-4 py-2 text-[11px] text-dim">{files.skipped.length} arquivo(s) não inspecionado(s) (excluídos, binários, grandes ou não suportados).</div>}
          </Panel>
          <div className="min-w-0">
            {path && file ? <>
              <div className="mb-2 flex items-center justify-between"><span className="mono truncate text-[12.5px] text-tech">{path}</span><span className="flex items-center gap-1 text-[11px] text-dim"><Lock size={12} />somente leitura</span></div>
              <CodeViewer path={path} content={file.content} focusLine={line} markers={file.findings.map((f: any) => ({ line: f.line, endLine: f.end_line, severity: f.severity, title: f.title, id: f.id }))}
                onMarkerClick={(m) => m.id && navigate(`/audits/${auditId}/findings/${m.id}`)} height="68vh" />
              {file.findings.length > 0 && (
                <div className="mt-3 flex flex-wrap gap-1.5">{file.findings.map((f: any) => (
                  <button key={f.id} onClick={() => openFile(path, f.line)} className="rounded-md border px-2 py-0.5 text-[11px]" style={{ color: SEV_COLOR[f.severity], borderColor: SEV_COLOR[f.severity] + '55' }}>L{f.line} · {f.title.slice(0, 48)}</button>))}</div>
              )}
            </> : <div className="panel"><Empty title="Selecione um arquivo" icon={<FileCode2 size={22} />}>Arquivos com achados exibem um contador colorido pela maior gravidade.</Empty></div>}
          </div>
          <div className="space-y-3">
            <Tabs value={side} onChange={setSide} items={[{ id: 'symbols', label: <Braces size={13} /> }, { id: 'search', label: <Search size={13} /> }, { id: 'deps', label: 'Deps' }, { id: 'compare', label: <GitCompare size={13} /> }]} />
            {err && <ErrorBox error={err} />}
            {side === 'symbols' && <Panel eyebrow="Estrutura" title="Funções e classes">
              {!file ? <p className="text-xs text-dim">Abra um arquivo.</p> : file.symbols.length === 0 ? <p className="text-xs text-dim">Nenhum símbolo identificado.</p> : (
                <div className="max-h-[55vh] space-y-0.5 overflow-auto">{file.symbols.map((s: any) => (
                  <button key={s.name + s.line} onClick={() => openFile(path, s.line)} className="flex w-full items-center justify-between rounded-md px-2 py-1 text-[12px] hover:bg-ink-800">
                    <span className="mono truncate"><span className={s.kind === 'class' ? 'text-ai' : 'text-tech'}>{s.kind === 'class' ? 'class ' : 'fn '}</span>{s.name}</span><span className="mono text-[10px] text-dim">L{s.line}</span></button>))}</div>)}
            </Panel>}
            {side === 'search' && <Panel eyebrow="Busca" title="Pesquisar no código">
              <form onSubmit={(e) => { e.preventDefault(); if (q.length >= 2) search() }} className="flex gap-2"><input className="input" value={q} onChange={(e) => setQ(e.target.value)} placeholder="texto literal" maxLength={100} /><Button type="submit">Ir</Button></form>
              {hits && <div className="mt-3 max-h-[50vh] space-y-1 overflow-auto">{hits.results.length === 0 && <p className="text-xs text-dim">Sem resultados.</p>}
                {hits.results.map((h: any, i: number) => <button key={i} onClick={() => openFile(h.file, h.line)} className="block w-full rounded-md p-1.5 text-left hover:bg-ink-800"><div className="mono text-[10.5px] text-tech">{h.file}:{h.line}</div><div className="mono truncate text-[11px] text-muted">{h.text}</div></button>)}
                {hits.truncated && <p className="text-[11px] text-medium">Resultados truncados em 300.</p>}</div>}
            </Panel>}
            {side === 'deps' && <Panel eyebrow="Módulos" title="Dependências do arquivo">
              {!path ? <p className="text-xs text-dim">Abra um arquivo.</p> : <>
                <div className="mono mb-1 text-[10px] text-dim uppercase">importa ({imports.length})</div>
                {imports.map((p: string) => <button key={p} onClick={() => openFile(p)} className="block truncate text-[12px] text-tech hover:underline">{p}</button>)}
                <div className="mono mt-3 mb-1 text-[10px] text-dim uppercase">importado por ({importedBy.length})</div>
                {importedBy.map((p: string) => <button key={p} onClick={() => openFile(p)} className="block truncate text-[12px] text-tech hover:underline">{p}</button>)}
                <p className="mt-3 text-[11px] text-dim">{modules?.notes}</p>
                <Link className="mt-2 inline-flex items-center gap-1 text-[12px] text-ai hover:underline" to={`/copilot?audit=${auditId}&q=${encodeURIComponent(`Quais riscos existem no arquivo ${path}?`)}`}><Sparkles size={12} />análise contextual no Copilot</Link>
              </>}
            </Panel>}
            {side === 'compare' && <Panel eyebrow="Versões" title="Comparar com outra auditoria">
              {!path ? <p className="text-xs text-dim">Abra um arquivo.</p> : sameProject.length === 0 ? <Notice>Nenhuma outra auditoria concluída do mesmo projeto.</Notice> : <>
                <select className="input" value={base} onChange={(e) => setBase(e.target.value)}><option value="">auditoria base…</option>{sameProject.map((a) => <option key={a.id} value={a.id}>{a.ref || 'padrão'} · {fmtDate(a.created)} · {shortId(a.id)}</option>)}</select>
                <Button className="mt-2 w-full" disabled={!base} onClick={compare}>Comparar arquivo</Button>
              </>}
            </Panel>}
          </div>
        </div>
      )}
      {!files && !error && <Loading />}
      {diff && <Panel className="mt-4" eyebrow="Diff" title={`${diff.path} — base → atual`}><DiffView diff={diff.diff} maxHeight={500} /></Panel>}
    </div>
  )
}
