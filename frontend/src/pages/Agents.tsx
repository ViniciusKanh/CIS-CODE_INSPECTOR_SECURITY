import { useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import { Background, Handle, Position, ReactFlow, type Edge, type Node } from '@xyflow/react'
import '@xyflow/react/dist/style.css'
import { Bot, Cpu, Radar, Save } from 'lucide-react'
import { api } from '../lib/api'
import { useApi } from '../lib/hooks'
import { ago } from '../lib/format'
import { Button, Empty, Field, KV, Loading, Notice, PageHeader, Panel, StatusDot, cx } from '../components/ui'

const IMPL: Record<string, [string, string]> = { deterministic: ['Determinístico', 'text-cyber border-cyber/40'], partial: ['Heurístico parcial', 'text-medium border-medium/40'], ai_optional: ['IA opcional', 'text-ai border-ai/40'] }
const COLORS: Record<string, string> = { running: '#38BDF8', completed: '#00E5A0', waiting: '#FACC15', idle: '#475569', not_selected: '#334155' }

function AgentNode({ data }: { data: any }) {
  const c = COLORS[data.status] || '#475569'
  return (
    <div className={cx('w-[170px] rounded-xl border bg-ink-900/95 px-3 py-2 text-left shadow-lg transition-all', data.selected && 'ring-2 ring-cyber')} style={{ borderColor: c + '99', boxShadow: data.status === 'running' ? `0 0 18px ${c}66` : undefined }}>
      <Handle type="target" position={Position.Top} className="!h-1.5 !w-1.5 !border-0 !bg-line" />
      <div className="flex items-center gap-1.5"><span className={cx('h-2 w-2 rounded-full', data.status === 'running' && 'animate-pulse-soft')} style={{ background: c }} /><span className="truncate text-[11.5px] font-semibold text-fg">{data.label}</span></div>
      <div className="mono mt-0.5 truncate text-[9.5px] text-muted">{data.sub}</div>
      <Handle type="source" position={Position.Bottom} className="!h-1.5 !w-1.5 !border-0 !bg-line" />
    </div>
  )
}
const nodeTypes = { agent: AgentNode }

export default function Agents() {
  const { data, loading } = useApi<any>('/agents', [], 3000)
  const [sel, setSel] = useState('Orchestrator')
  const agent = data?.agents?.find((a: any) => a.name === sel)
  const { data: activity } = useApi<any[]>(sel ? `/agents/${encodeURIComponent(sel)}/activity` : null, [sel])
  const { data: providers } = useApi<any>('/ai/providers')
  const [cfg, setCfg] = useState<{ provider: string; model: string } | null>(null)
  const [saved, setSaved] = useState(false)

  const statusOf = (a: any) => (data?.running_audit ? data.live?.[a.name] || 'waiting' : a.last_status === 'completed' ? 'completed' : a.last_status === 'not_selected' ? 'not_selected' : 'idle')

  const { nodes, edges } = useMemo(() => {
    if (!data) return { nodes: [] as Node[], edges: [] as Edge[] }
    const ag = data.agents as any[]
    const detection = ag.filter((a) => !['Orchestrator', 'Architecture Inspector', 'Evidence Validator', 'Remediation Advisor', 'Report Generator'].includes(a.name))
    // Layout compacto: coordenação no topo, inspetores em estações (4 colunas), consolidação na base.
    const pos: Record<string, { x: number; y: number }> = { Orchestrator: { x: 190, y: 0 }, 'Architecture Inspector': { x: 470, y: 0 } }
    detection.forEach((a, i) => { pos[a.name] = { x: (i % 4) * 190, y: 120 + Math.floor(i / 4) * 82 } })
    pos['Evidence Validator'] = { x: 95, y: 400 }; pos['Report Generator'] = { x: 475, y: 400 }; pos['Remediation Advisor'] = { x: 285, y: 480 }
    const nodes: Node[] = ag.map((a) => ({ id: a.name, type: 'agent', position: pos[a.name] || { x: 0, y: 0 }, data: { label: a.name, sub: a.specialty, status: statusOf(a), selected: a.name === sel } }))
    const running = !!data.running_audit
    const e = (s: string, t: string): Edge => ({ id: s + t, source: s, target: t, animated: running, style: { stroke: running ? '#38BDF8' : '#2F4260', strokeWidth: 1.2 } })
    const edges: Edge[] = [e('Orchestrator', 'Architecture Inspector'), ...detection.map((a) => e('Orchestrator', a.name)), ...detection.map((a) => e(a.name, 'Evidence Validator')),
      e('Architecture Inspector', 'Evidence Validator'), e('Evidence Validator', 'Remediation Advisor'), e('Evidence Validator', 'Report Generator'), e('Remediation Advisor', 'Report Generator')]
    return { nodes, edges }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [data, sel])

  if (loading && !data) return <Loading />
  if (!data) return null
  const current = cfg || { provider: agent?.ai_provider === 'none' ? '' : agent?.ai_provider || '', model: agent?.ai_model || '' }
  const saveCfg = async () => { await api(`/agents/${encodeURIComponent(sel)}/config`, { method: 'PUT', json: current }); setSaved(true); setTimeout(() => setSaved(false), 1500) }

  return (
    <div>
      <PageHeader eyebrow="05 / Agent Operations Center" title="Sala de operações dos agentes"
        subtitle="Visualização do pipeline de 16 agentes especializados. O estado reflete a auditoria em execução (eventos reais) ou o resultado da última auditoria concluída." />
      {data.running_audit ? <div className="mb-4"><Notice icon={<Radar size={15} />}>Auditoria em execução: <Link className="underline" to={`/live/${data.running_audit.id}`}>{data.running_audit.source}</Link> — os nós pulsam conforme os eventos do worker.</Notice></div>
        : <div className="mb-4"><Notice>{data.last_audit ? `Exibindo o estado da última auditoria concluída (${data.last_audit.source}, ${ago(data.last_audit.created)}).` : 'Nenhuma auditoria registrada neste workspace; os agentes estão ociosos.'}</Notice></div>}
      <div className="grid gap-4 xl:grid-cols-[1.6fr_1fr]">
        <Panel eyebrow="Colaboração" title="Fluxo entre agentes" pad={false}>
          <div className="h-[560px] rounded-b-[14px] bg-[radial-gradient(ellipse_at_center,rgba(0,229,160,.06),transparent_70%)]">
            <ReactFlow nodes={nodes} edges={edges} nodeTypes={nodeTypes} fitView fitViewOptions={{ padding: 0.08 }} proOptions={{ hideAttribution: true }}
              nodesDraggable={false} nodesConnectable={false} onNodeClick={(_, n) => { setSel(n.id); setCfg(null) }} minZoom={0.4} maxZoom={1.6}>
              <Background color="#1A2740" gap={22} />
            </ReactFlow>
          </div>
          <div className="flex flex-wrap gap-3 border-t border-line px-5 py-2.5 text-[11px]">
            {Object.entries({ running: 'em execução', completed: 'concluído', waiting: 'aguardando', idle: 'ocioso', not_selected: 'fora do perfil' }).map(([k, l]) => (
              <span key={k} className="flex items-center gap-1.5 text-muted"><span className="h-2 w-2 rounded-full" style={{ background: COLORS[k] }} />{l}</span>))}
          </div>
        </Panel>
        {agent ? (
          <div className="space-y-4">
            <Panel eyebrow="Identidade" title={<span className="flex items-center gap-2"><Bot size={16} className="text-cyber" />{agent.name}</span>}
              actions={<span className={cx('rounded-full border px-2 py-0.5 text-[10.5px]', IMPL[agent.implementation]?.[1])}>{IMPL[agent.implementation]?.[0]}</span>}>
              <KV items={[
                ['Especialidade', agent.specialty], ['Objetivo', agent.objective], ['Descrição', agent.description],
                ['Ferramentas', <span className="flex flex-wrap gap-1">{agent.tools.map((t: string) => <span key={t} className="mono rounded bg-ink-700 px-1.5 py-0.5 text-[10.5px]">{t}</span>)}</span>],
                ['Estado', <StatusDot status={statusOf(agent) === 'not_selected' ? 'idle' : statusOf(agent)} />],
                ['Resultados', `${agent.last_findings} achado(s) na última auditoria`], ['Recursos', `${(agent.last_duration || 0).toFixed(3)} s de CPU estimados · 0 tokens`],
                ['Limites', `até ${agent.limits.max_findings} achados · scanners ${agent.limits.tool_timeout}s`], ['Limitações', <span className="text-medium">{agent.limitations}</span>],
              ]} />
            </Panel>
            <Panel eyebrow="Modelo de IA" title="Configuração do agente">
              <div className="grid grid-cols-2 gap-3">
                <Field label="Provedor"><select className="input" value={current.provider} onChange={(e) => setCfg({ ...current, provider: e.target.value })}>
                  <option value="">padrão global ({providers?.settings?.provider || 'none'})</option><option value="none">nenhum</option>
                  {(providers?.providers || []).map((p: any) => <option key={p.id} value={p.id}>{p.label}{p.configured ? '' : ' (sem chave)'}</option>)}
                </select></Field>
                <Field label="Modelo"><input className="input mono" value={current.model} onChange={(e) => setCfg({ ...current, model: e.target.value })} placeholder="padrão do provedor" /></Field>
              </div>
              <div className="mt-3 flex items-center justify-between"><span className="text-[11px] text-dim">A detecção permanece determinística; o modelo é usado apenas por recursos de IA opcionais.</span>
                <Button size="sm" icon={<Save size={13} />} onClick={saveCfg}>{saved ? 'Salvo' : 'Salvar'}</Button></div>
            </Panel>
            <Panel eyebrow="Histórico" title="Atividades recentes">
              <div className="max-h-64 space-y-1.5 overflow-auto">
                {!activity?.length ? <Empty title="Sem atividades registradas" icon={<Cpu size={20} />} /> : activity.map((e: any) => (
                  <Link key={e.id} to={`/live/${e.audit_id}`} className="block rounded-lg p-1.5 text-[12px] hover:bg-ink-800"><span className="text-[#cbd5e1]">{e.message}</span><span className="mono ml-2 text-[10px] text-dim">{ago(e.at)}</span></Link>
                ))}
              </div>
            </Panel>
          </div>
        ) : <Empty title="Selecione um agente" />}
      </div>
    </div>
  )
}
