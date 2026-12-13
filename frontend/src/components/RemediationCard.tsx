import { useState } from 'react'
import { CheckCircle2, XCircle } from 'lucide-react'
import { api, download } from '../lib/api'
import { fmtDate } from '../lib/format'
import { DiffView } from './DiffView'
import { Button, ErrorBox, KV } from './ui'

export function RemediationCard({ rem, onDecided }: { rem: any; onDecided: () => void }) {
  const [note, setNote] = useState('')
  const [err, setErr] = useState<string | null>(null)
  const decide = async (status: string) => {
    try { await api(`/remediations/${rem.id}/decision`, { method: 'POST', json: { status, note } }); onDecided() } catch (e: any) { setErr(e.message) }
  }
  const r = rem.reinspection
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2 text-[12px]">
        <span className={`rounded-full border px-2 py-0.5 ${rem.status === 'APPROVED' ? 'border-cyber/40 text-cyber' : rem.status === 'REJECTED' ? 'border-crit/40 text-crit' : 'border-medium/40 text-medium'}`}>{rem.status === 'PROPOSED' ? 'Aguardando aprovação humana' : rem.status === 'APPROVED' ? 'Aprovado' : 'Rejeitado'}</span>
        <span className="mono text-dim">{rem.file} · {fmtDate(rem.created)}</span>
      </div>
      <DiffView diff={rem.patch} maxHeight={280} />
      <KV items={[['Justificativa', rem.rationale], ['Impacto', rem.impact], ['Testes sugeridos', rem.tests || '—'],
        ['Reinspeção', r ? <span className={r.resolved ? 'text-cyber' : 'text-high'}>{r.resolved ? 'achado não reaparece' : 'achado persiste'} · {r.findings_before}→{r.findings_after} achados no arquivo{r.introduced?.length ? ` · ${r.introduced.length} novo(s)` : ''}</span> : '—']]} />
      {r?.note && <p className="text-[11px] text-dim">{r.note}</p>}
      {err && <ErrorBox error={err} />}
      {rem.status === 'PROPOSED' ? (
        <div className="flex flex-wrap items-center gap-2">
          <input className="input !w-auto flex-1" placeholder="Observação da decisão (opcional)" value={note} onChange={(e) => setNote(e.target.value)} />
          <Button icon={<XCircle size={14} />} variant="danger" onClick={() => decide('REJECTED')}>Rejeitar</Button>
          <Button icon={<CheckCircle2 size={14} />} variant="primary" onClick={() => decide('APPROVED')}>Aprovar</Button>
        </div>
      ) : rem.status === 'APPROVED' && <a className="inline-flex items-center gap-1 text-[12.5px] text-tech hover:underline" href={`/api/remediations/${rem.id}/patch`} onClick={(e) => { e.preventDefault(); download(`/remediations/${rem.id}/patch`, 'cis.patch').catch((x) => setErr(x.message)) }}>Baixar patch aprovado (aplicação manual)</a>}
    </div>
  )
}

