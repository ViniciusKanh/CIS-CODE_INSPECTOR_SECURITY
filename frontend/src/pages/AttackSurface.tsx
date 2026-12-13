import { useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import { Background, Controls, Handle, MarkerType, Position, ReactFlow, type Edge, type Node } from '@xyflow/react'
import '@xyflow/react/dist/style.css'
import { Bot, Box, Cloud, Container, Database, Globe, KeyRound, Monitor, Server, Workflow } from 'lucide-react'
import { useApi } from '../lib/hooks'
import { SEV_COLOR } from '../lib/format'
import { AuditPicker, NoAudits, useAuditSelection } from '../components/AuditPicker'
import { Empty, ErrorBox, Loading, Notice, PageHeader, Panel, SeverityBadge, cx } from '../components/ui'

const ICON: Record<string, any> = { client: Globe, frontend: Monitor, backend: Server, database: Database, cache: Database, queue: Workflow, ai: Bot, auth: KeyRound, storage: Box, external: Cloud, container: Container, iac: Container }
const COLOR: Record<string, string> = { client: '#94A3B8', frontend: '#38BDF8', backend: '#00E5A0', database: '#FACC15', cache: '#FACC15', queue: '#38BDF8', ai: '#A78BFA', auth: '#F97316', storage: '#FACC15', external: '#A78BFA', container: '#64748B', iac: '#64748B' }
const COLUMNS = ['internet', 'cliente', 'aplicação', 'dados', 'terceiros', 'infraestrutura']

function CompNode({ data }: { data: any }) {
  const Icon = ICON[data.type] || Box
  const c = COLOR[data.type] || '#94A3B8'
  const worst = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'].find((s) => data.findings.some((f: any) => f.severity === s))
  return (
    <div className={cx('w-[190px] rounded-xl border bg-ink-900/95 px-3 py-2.5', data.selected && 'ring-2 ring-cyber')} style={{ borderColor: c + '88' }}>
      <Handle type="target" position={Position.Left} className="!border-0 !bg-line" />
      <div className="flex items-center gap-2"><Icon size={15} style={{ color: c }} /><span className="truncate text-[12px] font-semibold text-fg">{data.label}</span></div>
      <div className="mt-1 flex items-center justify-between"><span className="mono text-[9.5px] text-muted">{data.kind}</span>
        {data.count > 0 && <span className="mono rounded px-1.5 text-[10px] font-bold" style={{ color: SEV_COLOR[worst!], background: SEV_COLOR[worst!] + '22' }}>{data.count}</span>}</div>
      <Handle type="source" position={Position.Right} className="!border-0 !bg-line" />
    </div>
  )
}
const nodeTypes = { comp: CompNode }

export default function AttackSurface() {
  const { audits, selected, select, loading } = useAuditSelection()
  const { data, error } = useApi<any>(selected ? `/audits/${selected}/attack-surface` : null, [selected])
  const [sel, setSel] = useState<string | null>(null)

  const { nodes, edges } = useMemo(() => {
    if (!data) return { nodes: [] as Node[], edges: [] as Edge[] }
    const cols: Record<string, number> = {}
    const nodes: Node[] = data.components.map((c: any) => {
      const col = Math.max(0, COLUMNS.indexOf(c.boundary))
      const row = (cols[col] = (cols[col] ?? -1) + 1)
      const x = col <= 2 ? col * 260 : 3 * 260
      const y = col <= 2 ? row * 110 : (col - 3) * 0 + row * 100 + (col === 3 ? 0 : col === 4 ? 240 : 480)
      return { id: c.id, type: 'comp', position: { x, y }, data: { ...c, count: c.finding_count, selected: c.id === sel } }
    })
    // Reorganiza colunas da direita (dados/terceiros/infra) em sequência vertical.
    let yRight = 0
    for (const n of nodes.filter((n) => ['dados', 'terceiros', 'infraestrutura'].includes((n.data as any).boundary)).sort((a, b) => COLUMNS.indexOf((a.data as any).boundary) - COLUMNS.indexOf((b.data as any).boundary))) {
      n.position = { x: 3 * 260 + 40, y: yRight }; yRight += 100
    }
    const edges: Edge[] = data.edges.map((e: any, i: number) => ({
      id: `e${i}`, source: e.source, target: e.target, label: e.label,
      style: { stroke: e.sensitive ? '#F97316' : '#38BDF8', strokeDasharray: e.relation === 'inferred' ? '6 5' : undefined, strokeWidth: 1.4 },
      labelStyle: { fill: '#94A3B8', fontSize: 10 }, labelBgStyle: { fill: '#0D1424' }, markerEnd: { type: MarkerType.ArrowClosed, color: e.sensitive ? '#F97316' : '#38BDF8' },
    }))
    return { nodes, edges }
  }, [data, sel])

  if (!audits.length) return <><PageHeader eyebrow="09 / Attack Surface Map" title="Superfície de ataque" /><NoAudits loading={loading} /></>
  const comp = data?.components.find((c: any) => c.id === sel)
  return (
    <div>
      <PageHeader eyebrow="09 / Attack Surface Map" title="Superfície de ataque" subtitle="Componentes, fronteiras de confiança, pontos de entrada e fluxos de dados sensíveis extraídos do código. Linhas tracejadas indicam relações inferidas; contínuas, comprovadas por evidência."
        actions={<AuditPicker audits={audits} selected={selected} onSelect={(id) => { select(id); setSel(null) }} />} />
      {error && <ErrorBox error={error} />}
      {!data ? <Loading /> : data.components.length === 0 ? <div className="panel"><Empty title="Nenhum componente identificado" /></div> : (
        <div className="grid gap-4 xl:grid-cols-[1fr_340px]">
          <Panel pad={false}>
            <div className="flex flex-wrap gap-4 border-b border-line px-5 py-2.5 text-[11px] text-muted">
              {COLUMNS.filter((c) => data.trust_boundaries.includes(c)).map((c) => <span key={c} className="mono uppercase">▸ {c}</span>)}
              <span className="ml-auto flex items-center gap-3"><span className="flex items-center gap-1"><span className="h-0.5 w-5 bg-[#F97316]" />dado sensível</span><span className="flex items-center gap-1"><span className="h-0.5 w-5 border-t border-dashed border-tech" />inferido</span></span>
            </div>
            <div className="h-[600px]">
              <ReactFlow nodes={nodes} edges={edges} nodeTypes={nodeTypes} fitView proOptions={{ hideAttribution: true }} nodesConnectable={false} onNodeClick={(_, n) => setSel(n.id)} minZoom={0.3}>
                <Background color="#1A2740" gap={24} /><Controls showInteractive={false} className="!border-line !bg-ink-900" />
              </ReactFlow>
            </div>
          </Panel>
          <div className="space-y-4">
            {comp ? (
              <Panel eyebrow={comp.kind} title={comp.label}>
                <div className="text-[12.5px] text-muted">Fronteira de confiança: <span className="text-fg">{comp.boundary}</span></div>
                <div className="mono mt-3 mb-1 text-[10px] text-dim uppercase">Evidências</div>
                {comp.evidence.length === 0 ? <p className="text-xs text-dim">Componente inferido (sem evidência direta).</p> :
                  comp.evidence.map((e: any, i: number) => <Link key={i} to={`/code?audit=${selected}&path=${encodeURIComponent(e.file)}&line=${e.line}`} className="mono block text-[11.5px] text-tech hover:underline">{e.file}:{e.line}</Link>)}
                <div className="mono mt-3 mb-1 text-[10px] text-dim uppercase">Achados associados ({comp.finding_count})</div>
                <div className="max-h-72 space-y-1 overflow-auto">{comp.findings.map((f: any) => (
                  <Link key={f.id} to={`/audits/${selected}/findings/${f.id}`} className="flex items-start gap-2 rounded-md p-1 hover:bg-ink-800"><SeverityBadge sev={f.severity} compact /><span className="text-[12px]">{f.title}<span className="mono block text-[10px] text-dim">{f.file}:{f.line}</span></span></Link>))}</div>
                <p className="mt-2 text-[10.5px] text-dim">Associação por {comp.mapping}.</p>
              </Panel>
            ) : <Panel title="Componente"><p className="text-xs text-muted">Clique em um nó para ver evidências e achados.</p></Panel>}
            <Notice>Mapa estático: não confirma exposição real em produção (portas, firewall, autenticação de borda).</Notice>
          </div>
        </div>
      )}
      {data && (
        <Panel className="mt-4" eyebrow="Pontos de entrada" title={`Rotas inventariadas (${data.entry_points.length})`} pad={false}>
          {data.entry_points.length === 0 ? <Empty title="Nenhuma rota identificada">Frameworks suportados: FastAPI, Flask e Express.</Empty> : (
            <div className="max-h-80 overflow-auto"><table className="tbl"><thead><tr><th>Método</th><th>Rota</th><th>Handler</th><th>Local</th><th>Controle de acesso visível</th></tr></thead>
              <tbody>{data.entry_points.map((r: any, i: number) => (
                <tr key={i}><td className="mono text-xs">{r.method}</td><td className="mono text-xs">{r.path}</td><td className="mono text-xs">{r.handler || '—'}</td>
                  <td><Link className="mono text-[11px] text-tech hover:underline" to={`/code?audit=${selected}&path=${encodeURIComponent(r.file)}&line=${r.line}`}>{r.file}:{r.line}</Link></td>
                  <td className={r.auth_visible ? 'text-cyber' : 'text-high'}>{r.auth_visible ? 'sim' : 'não identificado'}</td></tr>))}</tbody></table></div>
          )}
        </Panel>
      )}
    </div>
  )
}
