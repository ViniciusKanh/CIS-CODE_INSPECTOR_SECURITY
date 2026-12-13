import { useEffect, useMemo } from 'react'
import { useSearchParams } from 'react-router-dom'
import { useApi } from '../lib/hooks'
import { fmtDate, shortId } from '../lib/format'
import { Empty, Loading } from './ui'
import { Link } from 'react-router-dom'
import { PlusCircle } from 'lucide-react'

/** Seleção da auditoria concluída em foco (persistida no parâmetro ?audit= da URL). */
export function useAuditSelection() {
  const [params, setParams] = useSearchParams()
  const { data: audits, loading } = useApi<any[]>('/audits')
  const completed = useMemo(() => (audits || []).filter((a) => a.status === 'completed'), [audits])
  const selected = params.get('audit') || completed[0]?.id || null
  useEffect(() => {
    if (!params.get('audit') && completed[0]) {
      const p = new URLSearchParams(params); p.set('audit', completed[0].id); setParams(p, { replace: true })
    }
  }, [completed, params, setParams])
  const select = (id: string) => { const p = new URLSearchParams(params); p.set('audit', id); setParams(p) }
  return { audits: completed, selected, select, loading }
}

export function AuditPicker({ audits, selected, onSelect }: { audits: any[]; selected: string | null; onSelect: (id: string) => void }) {
  return (
    <select className="input !w-auto max-w-[420px] !py-1.5 text-[13px]" value={selected || ''} onChange={(e) => onSelect(e.target.value)} aria-label="Auditoria em foco">
      {audits.map((a) => (
        <option key={a.id} value={a.id}>{a.source} · {a.ref || 'padrão'} · {fmtDate(a.created)} · {shortId(a.id)}</option>
      ))}
    </select>
  )
}

export function NoAudits({ loading }: { loading: boolean }) {
  if (loading) return <Loading />
  return (
    <div className="panel">
      <Empty title="Nenhuma auditoria concluída neste workspace" icon={<PlusCircle size={22} />}>
        Inicie uma auditoria em <Link className="text-cyber underline" to="/scan/new">New Security Scan</Link> ou ative o workspace <strong>Demonstração</strong> no topo para explorar dados sintéticos.
      </Empty>
    </div>
  )
}
