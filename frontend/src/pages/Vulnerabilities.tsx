import { useMemo, useState } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import { ChevronLeft, ChevronRight, Filter, Search, X } from 'lucide-react'
import { useApi } from '../lib/hooks'
import { fmtDate, SEV_LABEL, STATE_LABEL } from '../lib/format'
import { Button, Confidence, Empty, ErrorBox, Loading, Notice, PageHeader, Panel, SeverityBadge, StatePill, Tabs } from '../components/ui'

const FILTERS = ['severity', 'status', 'confidence', 'category', 'scanner', 'cwe', 'audit_id', 'project_id'] as const
type Group = 'none' | 'file' | 'rule' | 'category'

export default function Vulnerabilities() {
  const [params, setParams] = useSearchParams()
  const navigate = useNavigate()
  const [q, setQ] = useState(params.get('q') || '')
  const [group, setGroup] = useState<Group>('none')
  const query = new URLSearchParams()
  for (const k of [...FILTERS, 'q', 'sort', 'page']) { const v = params.get(k); if (v) query.set(k, v) }
  query.set('page_size', '50')
  const { data, error, loading, reload } = useApi<any>(`/findings?${query}`, [query.toString()])
  const set = (k: string, v: string | null) => { const p = new URLSearchParams(params); if (v) p.set(k, v); else p.delete(k); if (k !== 'page') p.delete('page'); setParams(p) }
  const page = Number(params.get('page') || 1)

  const grouped = useMemo(() => {
    if (!data || group === 'none') return null
    const m = new Map<string, any[]>()
    for (const f of data.items) { const k = group === 'file' ? f.file : group === 'rule' ? `${f.rule} · ${f.title}` : f.category; m.set(k, [...(m.get(k) || []), f]) }
    return [...m.entries()].sort((a, b) => b[1].length - a[1].length)
  }, [data, group])

  const facet = (name: string, labels: Record<string, string> = {}) => (
    <div>
      <div className="mono mb-1.5 text-[10px] tracking-widest text-dim uppercase">{name === 'severity' ? 'Gravidade' : name === 'status' ? 'Estado' : name === 'confidence' ? 'Confiança' : name === 'category' ? 'Categoria' : 'Fonte'}</div>
      <div className="space-y-0.5">
        {Object.entries(data?.facets?.[name] || {}).sort((a: any, b: any) => b[1] - a[1]).map(([k, n]) => (
          <button key={k} onClick={() => set(name, params.get(name) === k ? null : k)}
            className={`flex w-full items-center justify-between rounded-md px-2 py-1 text-[12px] ${params.get(name) === k ? 'bg-cyber/10 text-cyber' : 'text-muted hover:bg-ink-800 hover:text-fg'}`}>
            <span className="truncate">{labels[k] || k}</span><span className="mono text-[10.5px]">{n as number}</span>
          </button>
        ))}
      </div>
    </div>
  )

  const row = (f: any) => (
    <tr key={f.audit_id + f.id} className="row" onClick={() => navigate(`/audits/${f.audit_id}/findings/${f.id}`)}>
      <td><SeverityBadge sev={f.severity} compact /></td>
      <td className="max-w-[340px]"><div className="truncate font-medium">{f.title}</div><div className="mono truncate text-[10.5px] text-dim">{f.rule}{f.corroborated ? ' · corroborado' : ''}</div></td>
      <td className="mono max-w-[240px] truncate text-[11.5px] text-tech">{f.file}:{f.line}</td>
      <td><Confidence value={f.confidence} /></td>
      <td><StatePill state={f.status} /></td>
      <td className="mono text-[11px] whitespace-nowrap">{f.cwe || "—"}{f.cve ? <div className="text-high">{f.cve}</div> : null}</td>
      <td className="mono text-[11px] text-muted">{f.scanner}<div className="text-dim">{(f.agent || '').replace(' Inspector', '')}</div></td>
      <td className="mono text-[11px]">{f.priority}</td>
      <td className="text-[11.5px] text-muted">{fmtDate(f.created, false)}</td>
    </tr>
  )
  const active = FILTERS.filter((k) => params.get(k))

  return (
    <div>
      <PageHeader eyebrow="06 / Vulnerability Explorer" title="Central de investigação" subtitle="Achados da auditoria concluída mais recente de cada projeto (ou de uma auditoria específica). Gravidade, confiança e estado de validação são dimensões independentes." />
      <div className="grid gap-4 lg:grid-cols-[230px_1fr]">
        <Panel eyebrow="Filtros" title={<span className="flex items-center gap-2"><Filter size={14} />Facetas</span>}>
          <div className="space-y-4">{facet('severity', SEV_LABEL)}{facet('status', STATE_LABEL)}{facet('confidence')}{facet('category')}{facet('scanner')}</div>
        </Panel>
        <div className="min-w-0 space-y-3">
          <div className="flex flex-wrap items-center gap-2">
            <form className="relative min-w-[260px] flex-1" onSubmit={(e) => { e.preventDefault(); set('q', q.trim() || null) }}>
              <Search size={15} className="absolute top-2.5 left-3 text-dim" />
              <input className="input !pl-9" placeholder="Buscar título, arquivo, regra, CWE ou CVE…" value={q} onChange={(e) => setQ(e.target.value)} maxLength={100} />
            </form>
            <input className="input !w-32" placeholder="CWE-89" value={params.get('cwe') || ''} onChange={(e) => set('cwe', e.target.value.trim() || null)} />
            <select className="input !w-auto" value={params.get('sort') || 'severity'} onChange={(e) => set('sort', e.target.value)} aria-label="Ordenação">
              <option value="severity">Ordenar: gravidade</option><option value="confidence">confiança</option><option value="file">arquivo</option><option value="status">estado</option><option value="newest">mais recentes</option>
            </select>
            <Tabs value={group} onChange={setGroup} items={[{ id: 'none', label: 'Lista' }, { id: 'file', label: 'Arquivo' }, { id: 'rule', label: 'Regra' }, { id: 'category', label: 'Categoria' }]} />
          </div>
          {active.length > 0 && (
            <div className="flex flex-wrap gap-1.5">{active.map((k) => (
              <button key={k} onClick={() => set(k, null)} className="mono flex items-center gap-1 rounded-full border border-line px-2 py-0.5 text-[11px] text-muted hover:text-fg">{k}={params.get(k)?.slice(0, 12)}<X size={11} /></button>))}
              <button className="text-[11px] text-tech" onClick={() => setParams(new URLSearchParams())}>limpar</button></div>
          )}
          {error && <ErrorBox error={error} onRetry={reload} />}
          <Panel pad={false}>
            {loading && !data ? <Loading /> : !data?.items?.length ? <Empty title="Nenhum achado para estes filtros">Ausência de achados não comprova segurança — verifique a cobertura da auditoria.</Empty> : grouped ? (
              <div className="divide-y divide-line">
                {grouped.map(([k, items]) => (
                  <details key={k} className="group" open={grouped.length < 6}>
                    <summary className="flex cursor-pointer items-center justify-between px-4 py-2.5 text-[13px] hover:bg-ink-800"><span className="mono truncate">{k}</span><span className="mono text-xs text-muted">{items.length}</span></summary>
                    <table className="tbl"><tbody>{items.map(row)}</tbody></table>
                  </details>
                ))}
              </div>
            ) : (
              <div className="overflow-auto"><table className="tbl">
                <thead><tr><th>Grav.</th><th>Achado</th><th>Local</th><th>Confiança</th><th>Estado</th><th>CWE / CVE</th><th>Fonte</th><th>Prior.</th><th>Data</th></tr></thead>
                <tbody>{data.items.map(row)}</tbody>
              </table></div>
            )}
          </Panel>
          {data && data.total > data.page_size && (
            <div className="flex items-center justify-between text-xs text-muted">
              <span>{(page - 1) * data.page_size + 1}–{Math.min(page * data.page_size, data.total)} de {data.total}</span>
              <div className="flex gap-2"><Button size="sm" icon={<ChevronLeft size={13} />} disabled={page <= 1} onClick={() => set('page', String(page - 1))}>Anterior</Button>
                <Button size="sm" disabled={page * data.page_size >= data.total} onClick={() => set('page', String(page + 1))}>Próxima<ChevronRight size={13} /></Button></div>
            </div>
          )}
          {data && <Notice>{data.total} achado(s). CVSS é exibido apenas quando fornecido por uma base verificável (OSV/scanner); regras próprias do CIS não recebem pontuação CVSS inventada.</Notice>}
        </div>
      </div>
    </div>
  )
}
