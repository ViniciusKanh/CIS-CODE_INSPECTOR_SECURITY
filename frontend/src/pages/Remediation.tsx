import { useState } from 'react'
import { Link } from 'react-router-dom'
import { GitPullRequest, Wand2 } from 'lucide-react'
import { api } from '../lib/api'
import { useApi } from '../lib/hooks'
import { fmtDate, shortId } from '../lib/format'
import { AuditPicker, NoAudits, useAuditSelection } from '../components/AuditPicker'
import { RemediationCard } from '../components/RemediationCard'
import { Button, Empty, ErrorBox, Loading, Modal, Notice, PageHeader, Panel, SeverityBadge, Stat, Tabs } from '../components/ui'

export default function Remediation() {
  const { audits, selected, select, loading } = useAuditSelection()
  const { data: audit } = useApi<any>(selected ? `/audits/${selected}` : null, [selected])
  const { data: rems, reload } = useApi<any[]>(selected ? `/remediations?audit_id=${selected}` : null, [selected])
  const [tab, setTab] = useState<'PROPOSED' | 'APPROVED' | 'REJECTED'>('PROPOSED')
  const [open, setOpen] = useState<any>(null)
  const [busy, setBusy] = useState<string | null>(null)
  const [err, setErr] = useState<string | null>(null)
  if (!audits.length) return <><PageHeader eyebrow="14 / AI Remediation Center" title="Central de correções" /><NoAudits loading={loading} /></>
  if (!audit) return <Loading />
  const recs = audit.result.recommendations || []
  const generate = async (fid: string) => {
    setBusy(fid); setErr(null)
    try { const r = await api(`/audits/${selected}/findings/${fid}/remediation`, { method: 'POST' }); reload(true); setOpen(r) } catch (e: any) { setErr(e.message) } finally { setBusy(null) }
  }
  const list = (rems || []).filter((r) => r.status === tab)
  const findingTitle = (fid: string) => audit.result.findings.find((f: any) => f.id === fid)

  return (
    <div>
      <PageHeader eyebrow="14 / AI Remediation Center" title="Correções assistidas" subtitle="Recomendações priorizadas, patches gerados por transformações determinísticas, reinspeção automática e aprovação humana obrigatória. Nada é aplicado ao repositório."
        actions={<AuditPicker audits={audits} selected={selected} onSelect={select} />} />
      <div className="grid grid-cols-2 gap-4 md:grid-cols-4">
        <Stat label="Recomendações" value={recs.length} accent="#38BDF8" /><Stat label="Com patch assistido" value={recs.filter((r: any) => r.patch_available).length} accent="#A78BFA" />
        <Stat label="Aguardando aprovação" value={(rems || []).filter((r) => r.status === 'PROPOSED').length} accent="#FACC15" /><Stat label="Aprovados" value={(rems || []).filter((r) => r.status === 'APPROVED').length} accent="#00E5A0" />
      </div>
      {err && <div className="mt-4"><ErrorBox error={err} /></div>}
      <div className="mt-4 grid gap-4 xl:grid-cols-[1.3fr_1fr]">
        <Panel eyebrow="Prioridades" title="Plano de correção" pad={false}>
          {recs.length === 0 ? <Empty title="Sem recomendações" /> : (
            <div className="divide-y divide-line">{recs.map((r: any, i: number) => (
              <div key={r.rule} className="px-5 py-3.5">
                <div className="flex flex-wrap items-center gap-2"><span className="mono text-[11px] text-dim">#{i + 1}</span><SeverityBadge sev={r.severity} compact /><span className="mono text-[11px] text-muted">{r.priority} · risco {r.risk} · {r.rule} · {r.occurrences}×</span></div>
                <div className="mt-1 text-[13.5px] font-medium">{r.title}</div>
                <div className="mt-1 text-[12.5px] text-muted">{r.remediation}</div>
                <div className="mt-2 flex flex-wrap items-center gap-2">
                  {r.files.map((f: string) => <span key={f} className="mono rounded bg-ink-700 px-1.5 py-0.5 text-[10.5px]">{f}</span>)}
                  <span className="ml-auto flex gap-2">
                    <Link to={`/vulnerabilities?audit_id=${selected}&q=${encodeURIComponent(r.rule)}`}><Button size="sm">Achados</Button></Link>
                    {r.patch_available && <Button size="sm" variant="primary" icon={<Wand2 size={12} />} loading={busy === r.finding_ids[0]} onClick={() => generate(r.finding_ids[0])}>Gerar patch</Button>}
                  </span>
                </div>
              </div>))}</div>
          )}
        </Panel>
        <Panel eyebrow="Propostas" title="Patches" actions={<Tabs value={tab} onChange={setTab} items={[{ id: 'PROPOSED', label: 'Pendentes' }, { id: 'APPROVED', label: 'Aprovados' }, { id: 'REJECTED', label: 'Rejeitados' }]} />}>
          {list.length === 0 ? <Empty title="Nenhuma proposta neste estado" icon={<GitPullRequest size={22} />} /> : list.map((r) => {
            const f = findingTitle(r.finding_id)
            return (
              <button key={r.id} onClick={() => setOpen(r)} className="mb-2 block w-full rounded-xl border border-line p-3 text-left hover:border-line-strong">
                <div className="flex items-center gap-2">{f && <SeverityBadge sev={f.severity} compact />}<span className="truncate text-[13px]">{f?.title || r.finding_id}</span></div>
                <div className="mono mt-1 text-[10.5px] text-dim">{r.file} · {fmtDate(r.created)} · {shortId(r.id)} · reinspeção: {r.reinspection?.resolved ? 'resolvido' : 'persiste'}</div>
              </button>)
          })}
          <Notice>Integração futura com pull requests: o patch aprovado será enviado como PR para revisão — nunca mesclado automaticamente.</Notice>
        </Panel>
      </div>
      <Modal open={!!open} onClose={() => setOpen(null)} title="Proposta de correção" wide>{open && <RemediationCard rem={open} onDecided={() => { reload(true); setOpen(null) }} />}</Modal>
    </div>
  )
}
