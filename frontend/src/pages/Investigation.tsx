import { useEffect, useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { ArrowLeft, CheckCircle2, ExternalLink, History, Sparkles, Wand2, XCircle } from 'lucide-react'
import { api } from '../lib/api'
import { useApi } from '../lib/hooks'
import { fmtDate, STATE_LABEL } from '../lib/format'
import CodeViewer from '../components/CodeViewer'
import { RemediationCard } from '../components/RemediationCard'
import { Button, Confidence, ErrorBox, Field, KV, Loading, Notice, PageHeader, Panel, SeverityBadge, StatePill } from '../components/ui'

const NEEDS_NOTE = ['FALSE_POSITIVE', 'RISK_ACCEPTED', 'CONFIRMED', 'FIXED']

export default function Investigation() {
  const { aid, fid } = useParams()
  const navigate = useNavigate()
  const { data: f, error, reload } = useApi<any>(`/audits/${aid}/findings/${fid}`, [aid, fid])
  const { data: file, error: fileErr } = useApi<any>(f ? `/audits/${aid}/file?path=${encodeURIComponent(f.file)}` : null, [f?.file])
  const [state, setState] = useState('')
  const [note, setNote] = useState('')
  const [msg, setMsg] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  useEffect(() => { if (f) setState(f.status) }, [f])
  if (error) return <ErrorBox error={error} />
  if (!f) return <Loading />

  const saveState = async () => {
    setMsg(null)
    try { await api(`/audits/${aid}/findings/${fid}/status`, { method: 'POST', json: { status: state, note } }); setNote(''); reload(true) } catch (e: any) { setMsg(e.message) }
  }
  const propose = async () => {
    setBusy(true); setMsg(null)
    try { await api(`/audits/${aid}/findings/${fid}/remediation`, { method: 'POST' }); reload(true) } catch (e: any) { setMsg(e.message) } finally { setBusy(false) }
  }
  const v = f.validation || {}
  const markers = (file?.findings || []).map((x: any) => ({ line: x.line, endLine: x.end_line, severity: x.severity, title: x.title, id: x.id }))

  return (
    <div>
      <button onClick={() => navigate(-1)} className="mb-3 inline-flex items-center gap-1 text-xs text-muted hover:text-fg"><ArrowLeft size={13} />voltar</button>
      <PageHeader eyebrow="07 / Vulnerability Investigation" title={f.title}
        subtitle={<span className="flex flex-wrap items-center gap-2"><SeverityBadge sev={f.severity} /><Confidence value={f.confidence} /><StatePill state={f.status} />
          <span className="mono text-xs text-dim">{f.rule} · {f.cwe || 'sem CWE'}{f.cve ? ` · ${f.cve}` : ''}{f.cvss ? ` · CVSS ${f.cvss}` : ''} · {f.priority}</span></span>}
        actions={<Link to={`/copilot?audit=${aid}&q=${encodeURIComponent(`Por que ${fid} foi identificado?`)}`}><Button icon={<Sparkles size={14} />}>Perguntar ao Copilot</Button></Link>} />

      <div className="grid gap-4 xl:grid-cols-[1.35fr_1fr]">
        <div className="space-y-4">
          <Panel eyebrow="Evidência no código" title={<span className="mono text-[13px]">{f.file}:{f.line}{f.end_line && f.end_line !== f.line ? `-${f.end_line}` : ''}</span>}
            actions={<Link className="text-xs text-tech hover:underline" to={`/code?audit=${aid}&path=${encodeURIComponent(f.file)}&line=${f.line}`}>abrir no explorador</Link>}>
            {file ? <CodeViewer path={f.file} content={file.content} markers={markers} focusLine={f.line} height="440px" />
              : f.snippet ? (
                <pre className="mono overflow-auto rounded-xl border border-line bg-ink-950 p-3 text-[12px]">{f.snippet.lines.map((l: string, i: number) => {
                  const n = f.snippet.start + i
                  return <div key={i} className={n >= f.line && n <= (f.end_line || f.line) ? 'bg-high/15' : ''}><span className="mr-3 inline-block w-8 text-right text-dim">{n}</span>{l}</div>
                })}</pre>
              ) : <Notice tone="warn">{fileErr || 'Código não retido para esta auditoria.'}</Notice>}
            {file?.masked_lines?.length > 0 && <p className="mt-2 text-[11px] text-dim">{file.masked_lines.length} linha(s) com possível credencial mascaradas integralmente.</p>}
          </Panel>
          <Panel eyebrow="Correção" title="Correção recomendada">
            <p className="text-[13.5px] text-[#cbd5e1]">{f.remediation}</p>
            {f.tests && <p className="mt-2 text-[12.5px] text-muted"><span className="text-fg">Testes de validação:</span> {f.tests}</p>}
            <div className="mt-4">
              {f.remediations?.length ? f.remediations.map((r: any) => <div key={r.id} className="mb-4"><RemediationCard rem={r} onDecided={() => reload(true)} /></div>)
                : f.patch_supported ? <Button icon={<Wand2 size={14} />} variant="primary" loading={busy} onClick={propose}>Gerar proposta de patch</Button>
                  : <Notice>Não há transformação automática segura para esta regra. Aplique a recomendação manualmente e reaudite.</Notice>}
            </div>
            <p className="mt-3 text-[11px] text-dim">Nenhuma alteração é aplicada ao repositório auditado. Patches aprovados são exportados para aplicação manual e revisão em pull request.</p>
          </Panel>
        </div>
        <div className="space-y-4">
          <Panel eyebrow="Análise" title="Contexto técnico">
            <KV items={[
              ['Descrição', f.description || '—'], ['Evidência', f.evidence], ['Causa raiz', f.description || f.evidence], ['Impacto potencial', f.impact || 'Depende do contexto de uso.'],
              ['Condições', f.conditions || 'Não determinadas pela regra.'], ['Controles compensatórios', 'Não avaliados automaticamente; registre-os na justificativa ao aceitar o risco.'],
              ['Categoria', f.category], ['Agente', f.agent], ['Fontes', (f.sources || [f.scanner]).join(', ')], ['Auditoria', <Link className="mono text-xs text-tech" to={`/live/${aid}`}>{f.audit?.source} · {fmtDate(f.audit?.created)}</Link>],
            ]} />
          </Panel>
          <Panel eyebrow="Validação" title="Evidence Validator">
            <ul className="space-y-1.5 text-[12.5px]">
              {(v.checks || []).map((c: any) => <li key={c.check} className="flex items-center gap-2">{c.ok ? <CheckCircle2 size={14} className="text-cyber" /> : <XCircle size={14} className="text-high" />}{c.check}</li>)}
              {(v.notes || []).map((n: string) => <li key={n} className="text-[12px] text-medium">• {n}</li>)}
            </ul>
            <p className="mt-2 text-[11px] text-dim">{v.state_note}</p>
            {f.references?.length > 0 && <div className="mt-3 space-y-1">{f.references.map((r: string) => r.startsWith('http')
              ? <a key={r} href={r} target="_blank" rel="noopener noreferrer" className="flex items-center gap-1 text-[12px] text-tech hover:underline"><ExternalLink size={12} />{r}</a>
              : <div key={r} className="text-[12px] text-muted">{r}</div>)}</div>}
          </Panel>
          <Panel eyebrow="Decisão" title="Estado de validação">
            <div className="space-y-3">
              <Field label="Novo estado"><select className="input" value={state} onChange={(e) => setState(e.target.value)}>{Object.entries(f.state_labels || STATE_LABEL).map(([k, l]) => <option key={k} value={k}>{l as string}</option>)}</select></Field>
              <Field label={NEEDS_NOTE.includes(state) ? 'Justificativa (obrigatória)' : 'Observação'}><textarea className="input min-h-[64px]" value={note} onChange={(e) => setNote(e.target.value)} maxLength={2000} /></Field>
              {msg && <ErrorBox error={msg} />}
              <div className="flex justify-end"><Button variant="primary" onClick={saveState} disabled={state === f.status && !note}>Registrar</Button></div>
            </div>
            <div className="mt-4 border-t border-line pt-3">
              <div className="mono mb-2 flex items-center gap-1.5 text-[10px] tracking-widest text-dim uppercase"><History size={12} />Histórico</div>
              {f.history.length === 0 ? <p className="text-xs text-dim">Sem mudanças de estado.</p> : (
                <ol className="space-y-2 border-l border-line pl-3">
                  {f.history.map((h: any) => <li key={h.id} className="text-[12px]"><div><StatePill state={h.from_status} /> → <StatePill state={h.to_status} /></div>
                    <div className="mt-0.5 text-muted">{h.note || '—'}</div><div className="mono text-[10px] text-dim">{h.actor} · {fmtDate(h.at)}</div></li>)}
                </ol>
              )}
            </div>
          </Panel>
        </div>
      </div>
    </div>
  )
}
