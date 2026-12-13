import { useEffect, useMemo, useRef, useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { Ban, Bug, CheckCircle2, Circle, Clock, Cpu, FileSearch, FileText, Loader2, Radar, Terminal, Wrench, XCircle } from 'lucide-react'
import { api, streamUrl } from '../lib/api'
import { useApi } from '../lib/hooks'
import { fmtDate, SEV_COLOR, shortId } from '../lib/format'
import { Button, Empty, ErrorBox, Loading, Notice, PageHeader, Panel, Progress, SeverityBadge, StatusDot, cx } from '../components/ui'

type Ev = { id: number; at: string; kind: string; stage: string | null; agent: string | null; message: string; data: any }

function useAuditStream(id: string | undefined) {
  const [events, setEvents] = useState<Ev[]>([])
  const [status, setStatus] = useState<any>(null)
  const last = useRef(0)
  useEffect(() => {
    if (!id) return
    setEvents([]); last.current = 0
    let es: EventSource | null = null
    let closed = false
    const open = () => {
      es = new EventSource(streamUrl(id, last.current))
      es.addEventListener('audit', (m: MessageEvent) => {
        const e = JSON.parse(m.data); last.current = Math.max(last.current, e.id)
        setEvents((prev) => (prev.some((p) => p.id === e.id) ? prev : [...prev, e]))
      })
      es.addEventListener('status', (m: MessageEvent) => setStatus(JSON.parse(m.data)))
      es.addEventListener('end', () => { closed = true; es?.close() })
      es.onerror = () => { es?.close(); if (!closed) setTimeout(open, 2000) }
    }
    open()
    return () => { closed = true; es?.close() }
  }, [id])
  return { events, status }
}

function Elapsed({ start, end }: { start?: string; end?: string }) {
  const [, tick] = useState(0)
  useEffect(() => { if (end) return; const t = setInterval(() => tick((x) => x + 1), 1000); return () => clearInterval(t) }, [end])
  if (!start) return <>—</>
  const s = Math.max(0, ((end ? new Date(end).getTime() : Date.now()) - new Date(start).getTime()) / 1000)
  return <>{s < 60 ? `${s.toFixed(1)} s` : `${Math.floor(s / 60)} min ${Math.round(s % 60)} s`}</>
}

export default function LiveInspection() {
  const { id } = useParams()
  const navigate = useNavigate()
  const { data: audits } = useApi<any[]>(id ? null : '/audits', [id], 4000)
  const { data: agentsMeta } = useApi<any>('/agents')
  const { data: audit, reload } = useApi<any>(id ? `/audits/${id}` : null, [id])
  const { events, status } = useAuditStream(id)
  const [filter, setFilter] = useState('')
  const [cancelling, setCancelling] = useState(false)
  const logRef = useRef<HTMLDivElement>(null)

  const st = status?.status || audit?.status
  useEffect(() => { if (st && ['completed', 'failed', 'cancelled'].includes(st)) reload(true) }, [st, reload])
  useEffect(() => { const el = logRef.current; if (el && el.scrollHeight - el.scrollTop - el.clientHeight < 120) el.scrollTop = el.scrollHeight }, [events])

  const derived = useMemo(() => {
    const agents: Record<string, string> = {}
    const tools: Record<string, any> = {}
    const stagesDone = new Set<string>()
    let findings = 0, files: any = null
    const sev: Record<string, number> = {}
    for (const e of events) {
      if (e.kind === 'agent' && e.agent) agents[e.agent] = e.data?.status || agents[e.agent]
      if (e.kind === 'stage' && e.stage) stagesDone.add(e.stage)
      if (e.kind === 'tool' && e.data?.tool) tools[e.data.tool] = e.data
      if (e.kind === 'finding') { findings++; sev[e.data?.severity] = (sev[e.data?.severity] || 0) + 1 }
      if (e.kind === 'inventory') files = e.data
    }
    return { agents, tools, stagesDone, findings, files, sev }
  }, [events])

  if (!id) {
    const running = (audits || []).filter((a) => a.status === 'running' || a.status === 'queued')
    return (
      <div>
        <PageHeader eyebrow="04 / Live Inspection Center" title="Acompanhamento em tempo real" subtitle="Eventos emitidos pelo worker durante a auditoria (Server-Sent Events), sem temporizadores simulados." />
        <Panel title="Auditorias em andamento" eyebrow="Fila">
          {!audits ? <Loading /> : running.length === 0 ? <Empty title="Nenhuma auditoria em andamento" icon={<Radar size={22} />}>Inicie uma em <Link className="text-cyber underline" to="/scan/new">New Security Scan</Link>.</Empty> :
            running.map((a) => <Link key={a.id} to={`/live/${a.id}`} className="mb-2 flex items-center justify-between rounded-xl border border-line p-3 hover:border-line-strong"><span>{a.source}</span><StatusDot status={a.status} /></Link>)}
        </Panel>
        <Panel className="mt-4" title="Concluídas recentemente" eyebrow="Histórico" pad={false}>
          <table className="tbl"><thead><tr><th>Origem</th><th>Data</th><th>Status</th><th>ID</th></tr></thead>
            <tbody>{(audits || []).filter((a) => !running.includes(a)).slice(0, 12).map((a) => (
              <tr key={a.id} className="row" onClick={() => navigate(`/live/${a.id}`)}><td>{a.source}</td><td>{fmtDate(a.created)}</td><td><StatusDot status={a.status} /></td><td className="mono text-xs">{shortId(a.id)}</td></tr>))}</tbody></table>
        </Panel>
      </div>
    )
  }
  if (!audit) return <Loading />
  const stages: any[] = agentsMeta?.stages || []
  const live = st === 'running' || st === 'queued'
  const progress = status?.progress ?? audit.progress ?? 0
  const cancel = async () => { setCancelling(true); try { await api(`/audits/${id}/cancel`, { method: 'POST' }) } catch (e: any) { alert(e.message) } finally { setCancelling(false) } }
  const logs = events.filter((e) => !filter || (e.message + (e.agent || '')).toLowerCase().includes(filter.toLowerCase()))
  const res = audit.result

  return (
    <div>
      <PageHeader eyebrow="04 / Live Inspection Center" title={audit.source}
        subtitle={<span className="mono text-xs">auditoria {shortId(audit.id)} · perfil {audit.profile} · ref {audit.ref || 'padrão'} · commit {audit.commit_sha || 'não identificado'}</span>}
        actions={live ? <Button variant="danger" icon={<Ban size={15} />} onClick={cancel} loading={cancelling}>Cancelar com segurança</Button>
          : st === 'completed' ? <><Button icon={<Bug size={15} />} onClick={() => navigate(`/vulnerabilities?audit_id=${id}`)}>Achados</Button><Button icon={<FileText size={15} />} onClick={() => navigate(`/reports?audit=${id}`)}>Relatório</Button></> : null} />

      <div className="grid gap-4 md:grid-cols-5">
        <div className="panel p-4 md:col-span-2">
          <div className="flex items-center justify-between"><StatusDot status={st} /><span className="mono text-xs text-muted">{Math.round(progress * 100)}%</span></div>
          <div className="mt-3"><Progress value={st === 'completed' ? 1 : progress} live={live} /></div>
          <div className="mt-2 text-[12.5px] text-muted">Etapa atual: <span className="text-fg">{stages.find((s) => s.id === (status?.stage || audit.stage))?.label || (live ? 'na fila' : '—')}</span></div>
        </div>
        <div className="panel p-4"><div className="mono flex items-center gap-1.5 text-[10px] tracking-widest text-muted uppercase"><Clock size={12} />Tempo</div><div className="font-display mt-1 text-xl font-bold"><Elapsed start={audit.started || audit.created} end={live ? undefined : audit.finished} /></div></div>
        <div className="panel p-4"><div className="mono flex items-center gap-1.5 text-[10px] tracking-widest text-muted uppercase"><FileSearch size={12} />Arquivos</div><div className="font-display mt-1 text-xl font-bold">{derived.files ? `${derived.files.scanned}/${derived.files.discovered}` : '—'}</div></div>
        <div className="panel p-4"><div className="mono flex items-center gap-1.5 text-[10px] tracking-widest text-muted uppercase"><Bug size={12} />Achados</div><div className="font-display mt-1 text-xl font-bold">{res ? res.findings.length : derived.findings}</div>
          <div className="mono text-[10px] text-dim">tokens de IA: 0 (detecção determinística)</div></div>
      </div>
      {st === 'queued' && <div className="mt-4"><Notice icon={<Clock size={15} />}>Na fila durável, aguardando um worker livre. A auditoria permanece na fila mesmo se o servidor reiniciar.</Notice></div>}
      {st === 'failed' && <div className="mt-4"><ErrorBox error={audit.error || 'Falha na auditoria.'} /></div>}
      {st === 'cancelled' && <div className="mt-4"><Notice tone="warn">{audit.error || 'Auditoria cancelada.'} Arquivos temporários foram removidos.</Notice></div>}

      <div className="mt-4 grid gap-4 xl:grid-cols-[1.25fr_1fr]">
        <Panel eyebrow="Pipeline" title="Etapas da auditoria">
          <ol className="grid gap-1.5 md:grid-cols-2">
            {stages.map((s, i) => {
              const done = derived.stagesDone.has(s.id)
              const current = (status?.stage || audit.stage) === s.id && live
              const finished = st === 'completed' || (done && !current)
              return (
                <li key={s.id} className={cx('flex items-center gap-2.5 rounded-lg border px-2.5 py-2 text-[12.5px]', current ? 'border-tech/50 bg-tech/5' : 'border-line/60')}>
                  {current ? <Loader2 size={14} className="animate-spin text-tech" /> : finished ? <CheckCircle2 size={14} className="text-cyber" /> : st === 'failed' && !done ? <XCircle size={14} className="text-dim" /> : <Circle size={14} className="text-dim" />}
                  <span className="mono w-5 text-[10px] text-dim">{String(i + 1).padStart(2, '0')}</span>
                  <span className={finished || current ? 'text-fg' : 'text-muted'}>{s.label}</span>
                </li>
              )
            })}
          </ol>
        </Panel>
        <Panel eyebrow="Agentes" title="Estado dos agentes nesta auditoria">
          <div className="grid gap-1.5 sm:grid-cols-2">
            {(agentsMeta?.agents || []).map((a: any) => {
              const s = derived.agents[a.name] || (st === 'completed' ? (res?.agents?.find((x: any) => x.name === a.name)?.status) : undefined) || 'waiting'
              const label = s === 'not_selected' ? 'fora do perfil' : s === 'completed' ? 'concluído' : s === 'running' ? 'em execução' : 'aguardando'
              return <div key={a.id} className="flex items-center justify-between rounded-lg border border-line/60 px-2.5 py-1.5 text-[12px]"><span className="truncate">{a.name}</span><StatusDot status={s === 'not_selected' ? 'idle' : s} label={label} /></div>
            })}
          </div>
        </Panel>
      </div>

      <div className="mt-4 grid gap-4 xl:grid-cols-[1fr_1.25fr]">
        <Panel eyebrow="Ferramentas" title="Scanners executados">
          {Object.keys(derived.tools).length === 0 && !res?.tools?.length ? <Empty title="Nenhum scanner externo no plano" icon={<Wrench size={20} />}>Somente regras determinísticas do CIS.</Empty> : (
            <div className="space-y-2">
              {(res?.tools || Object.values(derived.tools)).map((t: any) => (
                <div key={t.tool} className="rounded-lg border border-line/60 p-2.5 text-[12.5px]">
                  <div className="flex items-center justify-between"><span className="mono">{t.tool}{t.version ? ` v${t.version}` : ''}</span><StatusDot status={t.status} /></div>
                  <div className="mt-1 text-[11.5px] text-muted">{t.findings ?? 0} achados · {t.duration ?? 0}s{t.errors?.[0] ? ` · ${t.errors[0]}` : ''}</div>
                </div>
              ))}
            </div>
          )}
          {(res?.tools || []).some((t: any) => t.status === 'unavailable') && <div className="mt-3"><Notice tone="warn">Scanners indisponíveis reduzem a cobertura. Instale com <span className="mono">python scripts/install_tools.py</span> (veja Settings › Scanners) e reaudite.</Notice></div>}
          {res && <div className="mt-4 space-y-1.5">
            <div className="mono text-[10px] tracking-widest text-dim uppercase">Gravidade</div>
            <div className="flex flex-wrap gap-2">{Object.entries(res.counts).map(([s, n]) => <span key={s} className="flex items-center gap-1.5"><SeverityBadge sev={s} compact /><span className="mono text-xs">{n as number}</span></span>)}</div>
          </div>}
        </Panel>
        <Panel eyebrow="Logs técnicos" title={<span className="flex items-center gap-2"><Terminal size={15} />Eventos ({events.length})</span>}
          actions={<input className="input !w-44 !py-1 text-xs" placeholder="filtrar…" value={filter} onChange={(e) => setFilter(e.target.value)} />}>
          <div ref={logRef} className="mono h-[340px] overflow-auto rounded-xl border border-line bg-ink-950 p-3 text-[11.5px] leading-relaxed">
            {logs.map((e) => (
              <div key={e.id} className="flex gap-2">
                <span className="shrink-0 text-dim">{new Date(e.at).toLocaleTimeString('pt-BR')}</span>
                <span className="shrink-0" style={{ color: e.kind === 'error' ? '#EF4444' : e.kind === 'finding' ? SEV_COLOR[e.data?.severity] || '#F97316' : e.kind === 'tool' ? '#A78BFA' : e.kind === 'stage' ? '#38BDF8' : '#00E5A0' }}>[{e.kind}]</span>
                {e.agent && <span className="shrink-0 text-muted">{e.agent}:</span>}
                <span className="text-[#cbd5e1]">{e.message}</span>
              </div>
            ))}
            {live && <div className="mt-1 flex items-center gap-2 text-tech"><Cpu size={12} className="animate-pulse-soft" />aguardando eventos do worker…</div>}
          </div>
          <p className="mt-2 text-[11px] text-dim">Valores sensíveis são mascarados no backend antes de serem registrados.</p>
        </Panel>
      </div>
    </div>
  )
}
