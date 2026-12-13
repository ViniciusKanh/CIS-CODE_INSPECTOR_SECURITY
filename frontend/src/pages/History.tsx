import { useMemo, useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { ArrowRight, GitCompareArrows, Trash2 } from 'lucide-react'
import { api } from '../lib/api'
import { useApi } from '../lib/hooks'
import { fmtDate, scoreColor, shortId, SEV_COLOR } from '../lib/format'
import { TrendChart } from '../components/charts'
import { Button, Empty, ErrorBox, Loading, PageHeader, Panel, SeverityBadge, SeverityBar, StatusDot, Tabs } from '../components/ui'

function FindingList({ items, aid }: { items: any[]; aid: string }) {
  if (!items.length) return <p className="p-3 text-xs text-dim">Nenhum.</p>
  return <div className="max-h-80 space-y-1 overflow-auto p-2">{items.map((f) => (
    <Link key={f.fingerprint || f.id} to={`/audits/${aid}/findings/${f.id}`} className="flex items-start gap-2 rounded-md p-1.5 hover:bg-ink-800"><SeverityBadge sev={f.severity} compact />
      <span className="min-w-0 text-[12px]"><span className="block truncate">{f.title}</span><span className="mono text-[10.5px] text-dim">{f.file}:{f.line}</span></span></Link>))}</div>
}

export default function History() {
  const { data: audits, error, loading, reload } = useApi<any[]>('/audits', [], 8000)
  const { data: projects } = useApi<any[]>('/projects')
  const navigate = useNavigate()
  const [project, setProject] = useState('')
  const [status, setStatus] = useState('')
  const [base, setBase] = useState('')
  const [head, setHead] = useState('')
  const [cmp, setCmp] = useState<any>(null)
  const [tab, setTab] = useState<'new' | 'fixed' | 'persistent'>('new')
  const [err, setErr] = useState<string | null>(null)
  const list = (audits || []).filter((a) => (!project || a.project_id === project) && (!status || a.status === status))
  const completed = list.filter((a) => a.status === 'completed')
  const trend = useMemo(() => [...completed].reverse().map((a) => ({ label: new Date(a.created).toLocaleString('pt-BR', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' }), score: a.summary?.score, high: (a.summary?.counts?.CRITICAL || 0) + (a.summary?.counts?.HIGH || 0) })), [completed])
  const compare = async () => { setErr(null); try { setCmp(await api(`/audits/compare?base=${base}&head=${head}`)) } catch (e: any) { setErr(e.message) } }
  const remove = async (id: string) => { if (!confirm('Excluir esta auditoria e seus dados retidos?')) return; try { await api(`/audits/${id}`, { method: 'DELETE' }); reload() } catch (e: any) { setErr(e.message) } }

  return (
    <div>
      <PageHeader eyebrow="16 / Audit History" title="Histórico de auditorias" subtitle="Compare branches, commits e versões: vulnerabilidades novas, corrigidas e persistentes, cobertura e evolução do risco." />
      <div className="mb-4 flex flex-wrap gap-2">
        <select className="input !w-auto" value={project} onChange={(e) => setProject(e.target.value)}><option value="">Todos os projetos</option>{(projects || []).map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}</select>
        <select className="input !w-auto" value={status} onChange={(e) => setStatus(e.target.value)}><option value="">Todos os status</option><option value="completed">Concluídas</option><option value="failed">Falhas</option><option value="cancelled">Canceladas</option><option value="running">Em execução</option></select>
      </div>
      {error && <ErrorBox error={error} />}
      {err && <div className="mb-4"><ErrorBox error={err} /></div>}
      <div className="grid gap-4 xl:grid-cols-[1fr_380px]">
        <Panel eyebrow="Evolução" title="Indicador e risco alto ao longo do tempo">{trend.length > 1 ? <TrendChart data={trend} height={220} /> : <Empty title="Histórico insuficiente" />}</Panel>
        <Panel eyebrow="Comparação" title={<span className="flex items-center gap-2"><GitCompareArrows size={15} />Comparar auditorias</span>}>
          <div className="space-y-2">
            <select className="input" value={base} onChange={(e) => setBase(e.target.value)}><option value="">Base (anterior)…</option>{completed.map((a) => <option key={a.id} value={a.id}>{a.source} · {a.ref || 'padrão'} · {fmtDate(a.created)}</option>)}</select>
            <select className="input" value={head} onChange={(e) => setHead(e.target.value)}><option value="">Atual…</option>{completed.map((a) => <option key={a.id} value={a.id}>{a.source} · {a.ref || 'padrão'} · {fmtDate(a.created)}</option>)}</select>
            <Button variant="primary" className="w-full" disabled={!base || !head || base === head} onClick={compare}>Comparar</Button>
          </div>
        </Panel>
      </div>
      {cmp && (
        <Panel className="mt-4" eyebrow="Resultado" title="Diferenças entre auditorias">
          <div className="grid gap-4 md:grid-cols-[1fr_auto_1fr]">
            {[cmp.base, null, cmp.head].map((s: any, i: number) => s ? (
              <div key={i} className="rounded-xl border border-line p-3 text-[12.5px]">
                <div className="mono text-[10px] text-dim uppercase">{i === 0 ? 'base' : 'atual'} · {shortId(s.id)}</div>
                <div className="mt-1 flex items-baseline gap-2"><span className="font-display text-3xl font-bold" style={{ color: scoreColor(s.score) }}>{s.score}</span><span className="text-muted">{s.ref || 'padrão'} · {s.commit || 'sem commit'}</span></div>
                <div className="mt-2"><SeverityBar counts={s.counts} /></div><div className="mt-1 text-[11px] text-dim">{s.coverage} arquivos inspecionados · {fmtDate(s.created)}</div>
              </div>) : <div key={i} className="flex flex-col items-center justify-center"><ArrowRight className="text-dim" /><span className={`font-display text-xl font-bold ${cmp.score_delta >= 0 ? 'text-cyber' : 'text-crit'}`}>{cmp.score_delta >= 0 ? '+' : ''}{cmp.score_delta}</span></div>)}
          </div>
          <div className="mt-4"><Tabs value={tab} onChange={setTab} items={[{ id: 'new', label: 'Novas', count: cmp.new.length }, { id: 'fixed', label: 'Corrigidas', count: cmp.fixed.length }, { id: 'persistent', label: 'Persistentes', count: cmp.persistent.length }]} /></div>
          <div className="mt-2 rounded-xl border border-line"><FindingList items={cmp[tab]} aid={tab === 'fixed' ? cmp.base.id : cmp.head.id} /></div>
          <p className="mt-2 text-[11px] text-dim">{cmp.note}</p>
        </Panel>
      )}
      <Panel className="mt-4" eyebrow="Registro" title={`Auditorias (${list.length})`} pad={false}>
        {loading && !audits ? <Loading /> : list.length === 0 ? <Empty title="Nenhuma auditoria" /> : (
          <div className="overflow-auto"><table className="tbl">
            <thead><tr><th>Data</th><th>Origem</th><th>Ref / commit</th><th>Perfil</th><th>Gatilho</th><th>Status</th><th>Indicador</th><th>Achados</th><th>Duração</th><th></th></tr></thead>
            <tbody>{list.map((a) => (
              <tr key={a.id} className="row" onClick={() => navigate(`/live/${a.id}`)}>
                <td className="text-[12px]">{fmtDate(a.created)}</td><td className="max-w-[240px] truncate">{a.source}</td>
                <td className="mono text-[11px]">{a.ref || 'padrão'} · {shortId(a.commit_sha)}</td><td className="text-[12px]">{a.profile}</td><td className="text-[12px]">{a.trigger}</td>
                <td><StatusDot status={a.status} /></td><td className="font-display font-bold" style={{ color: scoreColor(a.summary?.score) }}>{a.summary?.score ?? '—'}</td>
                <td className="w-36">{a.summary?.counts ? <div className="flex gap-1.5 text-[11px] mono">{['CRITICAL', 'HIGH', 'MEDIUM'].map((s) => <span key={s} style={{ color: SEV_COLOR[s] }}>{a.summary.counts[s]}</span>)}</div> : '—'}</td>
                <td className="mono text-[11px]">{a.summary?.duration ? `${a.summary.duration}s` : '—'}</td>
                <td onClick={(e) => e.stopPropagation()}>{['completed', 'failed', 'cancelled'].includes(a.status) && <button className="text-dim hover:text-crit" onClick={() => remove(a.id)} aria-label="Excluir"><Trash2 size={14} /></button>}</td>
              </tr>))}</tbody></table></div>
        )}
      </Panel>
    </div>
  )
}
