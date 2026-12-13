import { useMemo } from 'react'
import { Link } from 'react-router-dom'
import { Background, Controls, MarkerType, ReactFlow, type Edge, type Node } from '@xyflow/react'
import '@xyflow/react/dist/style.css'
import { useApi } from '../lib/hooks'
import { AuditPicker, NoAudits, useAuditSelection } from '../components/AuditPicker'
import { HBars } from '../components/charts'
import { Empty, Loading, Notice, PageHeader, Panel, Stat } from '../components/ui'

const PALETTE = ['#00E5A0', '#38BDF8', '#A78BFA', '#FACC15', '#F97316', '#94A3B8']

export default function Architecture() {
  const { audits, selected, select, loading } = useAuditSelection()
  const { data: audit } = useApi<any>(selected ? `/audits/${selected}` : null, [selected])
  const res = audit?.result
  const mod = res?.architecture?.modules
  const fanIn = useMemo(() => {
    const m: Record<string, number> = {}
    for (const e of mod?.edges || []) m[e.target] = (m[e.target] || 0) + 1
    return m
  }, [mod])

  const graph = useMemo(() => {
    if (!mod) return { nodes: [] as Node[], edges: [] as Edge[] }
    const ids = [...new Set((mod.edges as any[]).flatMap((e) => [e.source, e.target]))].slice(0, 90)
    const groups = [...new Set(ids.map((id) => id.split('/').slice(0, -1).join('/') || '(raiz)'))]
    const perGroup: Record<string, number> = {}
    const nodes: Node[] = ids.map((id) => {
      const g = id.split('/').slice(0, -1).join('/') || '(raiz)'
      const gi = groups.indexOf(g); const row = (perGroup[g] = (perGroup[g] ?? -1) + 1)
      const color = PALETTE[gi % PALETTE.length]
      return { id, position: { x: gi * 230, y: row * 58 }, data: { label: id.split('/').pop() },
        style: { background: '#0D1424', color: '#F1F5F9', border: `1px solid ${color}88`, borderRadius: 10, fontSize: 11, fontFamily: 'JetBrains Mono', width: 190, padding: 6, boxShadow: (fanIn[id] || 0) >= 4 ? `0 0 12px ${color}55` : undefined } }
    })
    const set = new Set(ids)
    const edges: Edge[] = (mod.edges as any[]).filter((e) => set.has(e.source) && set.has(e.target)).map((e, i) => ({ id: `m${i}`, source: e.source, target: e.target, style: { stroke: '#2F4260' }, markerEnd: { type: MarkerType.ArrowClosed, color: '#2F4260' } }))
    return { nodes, edges }
  }, [mod, fanIn])

  if (!audits.length) return <><PageHeader eyebrow="12 / Architecture Intelligence" title="Inteligência arquitetural" /><NoAudits loading={loading} /></>
  if (!audit) return <Loading />
  const langs = Object.entries(res.languages || {}).map(([name, value]) => ({ name, value: value as number })).sort((a, b) => b.value - a.value).slice(0, 10)
  const inv = res.inventory || {}
  const debt = res.architecture.debt
  const quality = (res.findings || []).filter((f: any) => f.category === 'Qualidade')
  const critical = [...(res.architecture.components || [])].filter((c: any) => c.type !== 'client')
    .map((c: any) => ({ ...c, n: (res.findings || []).filter((f: any) => c.files.includes(f.file)).length })).sort((a: any, b: any) => b.n - a.n).slice(0, 6)
  const recs: string[] = []
  if (mod?.cycles?.length) recs.push(`Quebre ${mod.cycles.length} ciclo(s) de dependência entre módulos (inversão de dependência ou módulo intermediário).`)
  const unstableHubs = (mod?.top_coupled || []).filter((r: any) => r.fan_in >= 3 && r.instability > 0.6)
  if (unstableHubs.length) recs.push(`Módulos muito usados e instáveis: ${unstableHubs.map((r: any) => r.module).join(', ')} — estabilize interfaces.`)
  if (debt.large_files.length) recs.push(`${debt.large_files.length} arquivo(s) acima de 800 linhas: separe responsabilidades.`)
  if (quality.some((f: any) => f.rule === 'CIS-QUAL-002')) recs.push('Substitua capturas genéricas de exceção por tratamentos específicos e logados.')
  const unguarded = (res.architecture.entry_points || []).filter((r: any) => !r.auth_visible).length
  if (unguarded) recs.push(`${unguarded} rota(s) sem controle de acesso visível: centralize autenticação em middleware/dependência explícita.`)

  return (
    <div>
      <PageHeader eyebrow="12 / Architecture Intelligence" title="Inteligência arquitetural" subtitle="Inventário tecnológico, organização de módulos, acoplamento, coesão e débitos técnicos — derivados estaticamente do snapshot."
        actions={<AuditPicker audits={audits} selected={selected} onSelect={select} />} />
      <div className="grid grid-cols-2 gap-4 md:grid-cols-5">
        <Stat label="Módulos" value={mod?.count ?? 0} accent="#38BDF8" /><Stat label="Dependências internas" value={mod?.edges?.length ?? 0} accent="#A78BFA" />
        <Stat label="Ciclos" value={mod?.cycles?.length ?? 0} accent={mod?.cycles?.length ? '#F97316' : '#00E5A0'} /><Stat label="Componentes" value={res.architecture.components.length} accent="#00E5A0" />
        <Stat label="Pendências (TODO)" value={debt.todo} accent="#FACC15" />
      </div>
      <div className="mt-4 grid gap-4 lg:grid-cols-3">
        <Panel eyebrow="Inventário" title="Linguagens (arquivos)">{langs.length ? <HBars data={langs} /> : <Empty title="—" />}</Panel>
        <Panel eyebrow="Tecnologias" title="Stack identificada">
          {[['Frameworks', inv.frameworks], ['Bancos / cache', inv.databases], ['Provedores de IA', inv.ai_providers], ['Hosts externos', inv.external_hosts], ['IaC', inv.iac]].map(([k, v]: any) => (
            <div key={k} className="mb-2.5"><div className="mono mb-1 text-[10px] text-dim uppercase">{k}</div>
              <div className="flex flex-wrap gap-1">{v?.length ? v.slice(0, 12).map((x: string) => <span key={x} className="mono rounded bg-ink-700 px-1.5 py-0.5 text-[11px]">{x}</span>) : <span className="text-xs text-dim">nenhum</span>}</div></div>))}
        </Panel>
        <Panel eyebrow="Recomendações" title="Melhorias arquiteturais">
          {recs.length === 0 ? <Empty title="Sem recomendações estruturais" /> : <ul className="space-y-2 text-[12.5px] text-[#cbd5e1]">{recs.map((r) => <li key={r}>• {r}</li>)}</ul>}
        </Panel>
      </div>
      <Panel className="mt-4" eyebrow="Organização de módulos" title="Grafo de dependências internas" pad={false}>
        {graph.nodes.length === 0 ? <Empty title="Nenhuma dependência interna resolvida">O grafo cobre imports Python e imports relativos JS/TS.</Empty> : (
          <div className="h-[480px]"><ReactFlow nodes={graph.nodes} edges={graph.edges} fitView proOptions={{ hideAttribution: true }} nodesConnectable={false} minZoom={0.2} maxZoom={1.1}><Background color="#1A2740" gap={24} /><Controls showInteractive={false} /></ReactFlow></div>
        )}
        <div className="border-t border-line px-5 py-2 text-[11px] text-dim">{mod?.notes} Colunas = diretórios; brilho = alto fan-in (componente crítico).</div>
      </Panel>
      <div className="mt-4 grid gap-4 lg:grid-cols-3">
        <Panel eyebrow="Acoplamento" title="Módulos mais acoplados" pad={false}>
          <table className="tbl"><thead><tr><th>Módulo</th><th>Fan-in</th><th>Fan-out</th><th>Instab.</th></tr></thead>
            <tbody>{(mod?.top_coupled || []).slice(0, 10).map((r: any) => (
              <tr key={r.module}><td className="mono max-w-[180px] truncate text-[11px]"><Link className="text-tech hover:underline" to={`/code?audit=${selected}&path=${encodeURIComponent(r.module)}`}>{r.module}</Link></td><td className="mono">{r.fan_in}</td><td className="mono">{r.fan_out}</td><td className="mono">{r.instability}</td></tr>))}</tbody></table>
        </Panel>
        <Panel eyebrow="Coesão" title="Por diretório">
          {Object.entries(mod?.group_cohesion || {}).map(([g, v]: any) => <div key={g} className="mb-2"><div className="flex justify-between text-[12px]"><span className="mono">{g}</span><span className="mono">{v ?? '—'}</span></div>
            <div className="mt-1 h-1.5 rounded-full bg-ink-700"><div className="h-1.5 rounded-full bg-tech" style={{ width: `${(v ?? 0) * 100}%` }} /></div></div>)}
          {mod?.cycles?.length > 0 && <><div className="mono mt-4 mb-1 text-[10px] text-dim uppercase">Ciclos</div>{mod.cycles.slice(0, 5).map((c: string[], i: number) => <div key={i} className="mono text-[11px] text-high">{c.join(' → ')}</div>)}</>}
        </Panel>
        <Panel eyebrow="Componentes críticos" title="Concentração de achados">
          {critical.map((c: any) => <div key={c.id} className="flex justify-between py-1 text-[12.5px]"><span>{c.label}<span className="ml-1.5 text-[10.5px] text-dim">{c.kind}</span></span><span className="mono">{c.n}</span></div>)}
          <div className="mono mt-4 mb-1 text-[10px] text-dim uppercase">Débitos técnicos</div>
          <ul className="space-y-1 text-[12px] text-muted"><li>{debt.todo} marcadores TODO/FIXME</li><li>{debt.large_files.length} arquivos extensos</li>
            <li>{quality.filter((f: any) => f.rule === 'CIS-QUAL-003').length} funções extensas</li><li>{quality.filter((f: any) => f.rule === 'CIS-QUAL-002').length} capturas genéricas de exceção</li></ul>
        </Panel>
      </div>
      <div className="mt-4"><Notice>Métricas estruturais simplificadas (sem complexidade ciclomática nem análise de tipos). Use como orientação, não como avaliação definitiva da arquitetura.</Notice></div>
    </div>
  )
}
