import { useState } from 'react'
import { Link } from 'react-router-dom'
import { AlertTriangle, Crosshair, Download, Lock, ShieldAlert, Sparkles, Target, Unlock } from 'lucide-react'
import { api, download } from '../lib/api'
import { useApi } from '../lib/hooks'

import { AuditPicker, NoAudits, useAuditSelection } from '../components/AuditPicker'
import { Button, Empty, ErrorBox, Loading, Notice, PageHeader, Panel, SafeMarkdown, SeverityBadge, Stat, Toggle } from '../components/ui'

const RATING: Record<string, string> = { 'crítico': '#EF4444', 'alto': '#F97316', 'moderado': '#FACC15', 'baixo (nos itens verificados)': '#00E5A0', 'não avaliado': '#64748B' }
const STAGE_COLOR: Record<string, string> = { 'Exposição': '#38BDF8', 'Entrada maliciosa': '#A78BFA', 'Abuso': '#F97316', 'Acesso': '#F97316', 'Execução remota': '#EF4444', 'Acesso a dados': '#F97316', 'Movimento lateral / acesso interno': '#A78BFA', 'Impacto': '#EF4444' }

export default function Threat() {
  const { audits, selected, select, loading } = useAuditSelection()
  const { data, error } = useApi<any>(selected ? `/audits/${selected}/threat` : null, [selected])
  const { data: providers } = useApi<any>('/ai/providers')
  const { data: settings } = useApi<any>('/settings')
  const [narrative, setNarrative] = useState<any>(null)
  const [busy, setBusy] = useState(false)
  const [code, setCode] = useState(false)
  const [err, setErr] = useState<string | null>(null)

  const aiReady = providers?.settings?.provider && providers.settings.provider !== 'none'
  const codeAllowed = !!settings?.settings?.privacy?.allow_ai_code_transfer
  const genNarrative = async () => {
    setBusy(true); setErr(null)
    try { setNarrative(await api('/ai/analysis', { method: 'POST', json: { audit_id: selected, kind: 'narrative', include_code: code } })) }
    catch (e: any) { setErr(e.message) } finally { setBusy(false) }
  }

  if (!audits.length) return <><PageHeader eyebrow="19 / Threat & Attack Paths" title="Caminhos de ataque" /><NoAudits loading={loading} /></>
  if (error) return <ErrorBox error={error} />
  if (!data) return <Loading />
  const sm = data.summary || {}
  const exp = data.exposure || {}
  const paths = data.attack_paths || []

  return (
    <div>
      <PageHeader eyebrow="19 / Threat & Attack Paths" title="Modelagem de ameaças e caminhos de ataque"
        subtitle="Diagnóstico no ponto de vista do atacante, encadeando evidências reais (rota → falha → sink → ativo). Análise estática: nenhum ataque é executado."
        actions={<>
          <AuditPicker audits={audits} selected={selected} onSelect={(id) => { select(id); setNarrative(null) }} />
          <Button icon={<Download size={14} />} onClick={() => download(`/audits/${selected}/report?kind=threat&format=md`, 'caminhos-de-ataque.md').catch((e) => setErr(e.message))}>Relatório</Button>
        </>} />
      <div className="mb-4"><Notice tone="warn" icon={<ShieldAlert size={15} />}>{data.disclaimer} Para teste dinâmico (DAST), use um ambiente e uma autorização de escopo definidos — o CIS não realiza intrusão ativa.</Notice></div>
      {err && <div className="mb-4"><ErrorBox error={err} /></div>}

      <div className="grid grid-cols-2 gap-4 md:grid-cols-5">
        <div className="panel panel-hover relative overflow-hidden p-4">
          <div className="absolute inset-x-0 top-0 h-px" style={{ background: `linear-gradient(90deg,transparent,${RATING[sm.risk_rating] || '#64748B'},transparent)` }} />
          <div className="mono text-[10.5px] tracking-widest text-muted uppercase">Exposição</div>
          <div className="font-display mt-2 text-xl font-bold capitalize" style={{ color: RATING[sm.risk_rating] || '#64748B' }}>{sm.risk_rating || '—'}</div>
        </div>
        <Stat label="Caminhos" value={sm.attack_paths ?? 0} accent="#38BDF8" icon={<Target size={15} />} />
        <Stat label="Exploráveis" value={sm.confirmed_exploitable ?? 0} accent="#EF4444" icon={<Crosshair size={15} />} hint="fluxo de dados confirmado" />
        <Stat label="Sem autenticação" value={sm.unauthenticated_paths ?? 0} accent="#F97316" icon={<Unlock size={15} />} />
        <Stat label="Entradas" value={exp.entry_points ?? 0} accent="#A78BFA" hint={`${exp.unauthenticated_entry_points ?? 0} sem auth · ${exp.secrets ?? 0} segredos`} />
      </div>

      <div className="mt-4 grid gap-4 xl:grid-cols-[1.5fr_1fr]">
        <Panel eyebrow="Caminhos" title="Cadeias de ataque priorizadas" pad={false}>
          {paths.length === 0 ? <Empty title="Nenhum caminho derivado nos itens verificados">Isso não comprova ausência de risco — a cobertura é limitada e não há teste dinâmico.</Empty> : (
            <div className="divide-y divide-line">
              {paths.map((p: any, i: number) => (
                <div key={p.id} className="px-5 py-4">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="mono text-[11px] text-dim">#{i + 1}</span><SeverityBadge sev={p.severity} compact />
                    {p.unauthenticated ? <span className="inline-flex items-center gap-1 rounded-full border border-high/40 px-2 py-0.5 text-[10.5px] text-high"><Unlock size={11} />sem autenticação</span>
                      : <span className="inline-flex items-center gap-1 rounded-full border border-line px-2 py-0.5 text-[10.5px] text-muted"><Lock size={11} />requer sessão</span>}
                    <span className="mono text-[10.5px] text-dim">{p.cwe} · STRIDE {p.stride} · explorab. {p.exploitability}</span>
                    {p.kind === 'fluxo-confirmado' && <span className="rounded-full bg-crit/15 px-2 py-0.5 text-[10.5px] text-crit">fluxo confirmado</span>}
                  </div>
                  <div className="mt-1.5 text-[14px] font-semibold">{p.title}</div>
                  <div className="mt-0.5 text-[12.5px] text-muted">{p.impact}</div>
                  <ol className="mt-3 space-y-1.5">
                    {p.steps.map((s: any, j: number) => (
                      <li key={j} className="flex items-start gap-2 text-[12.5px]">
                        <span className="mono mt-0.5 shrink-0 rounded px-1.5 py-0.5 text-[9.5px] uppercase" style={{ color: STAGE_COLOR[s.stage] || '#94A3B8', background: (STAGE_COLOR[s.stage] || '#94A3B8') + '1f' }}>{s.stage}</span>
                        <span className="text-[#cbd5e1]">{s.detail}</span>
                      </li>
                    ))}
                  </ol>
                  <div className="mt-2 flex flex-wrap items-center gap-2 text-[11px]">
                    {p.preconditions?.length > 0 && <span className="text-dim">Pré-condições: {p.preconditions.join(' · ')}</span>}
                    {p.components?.length > 0 && <span className="text-ai">{p.components.join(', ')}</span>}
                    {p.finding_ids?.map((fid: string) => <Link key={fid} to={`/audits/${selected}/findings/${fid}`} className="mono rounded border border-line px-1.5 py-0.5 text-tech hover:border-tech/50">evidência</Link>)}
                  </div>
                </div>
              ))}
            </div>
          )}
        </Panel>
        <div className="space-y-4">
          <Panel eyebrow="STRIDE" title="Distribuição de ameaças">
            {Object.keys(data.stride || {}).length === 0 ? <Empty title="—" /> : Object.entries(data.stride).sort((a: any, b: any) => b[1] - a[1]).map(([k, v]: any) => (
              <div key={k} className="mb-2"><div className="flex justify-between text-[12.5px]"><span>{k}</span><span className="mono">{v}</span></div>
                <div className="mt-1 h-1.5 rounded-full bg-ink-700"><div className="h-1.5 rounded-full bg-ai" style={{ width: `${Math.min(100, (v as number) * 18)}%` }} /></div></div>
            ))}
          </Panel>
          <Panel eyebrow="Superfície" title="Exposição">
            <ul className="space-y-1.5 text-[12.5px] text-muted">
              <li>Pontos de entrada: <span className="text-fg">{exp.entry_points ?? 0}</span> ({exp.unauthenticated_entry_points ?? 0} sem autenticação)</li>
              <li>Fluxos de dados confirmados: <span className="text-fg">{exp.confirmed_dataflows ?? 0}</span></li>
              <li>Sinks expostos: {(exp.exposed_sinks || []).join(', ') || '—'}</li>
              <li>Componentes sensíveis: {(exp.sensitive_components || []).join(', ') || '—'}</li>
              <li>Exposto à internet: {exp.internet_exposed ? 'sim' : 'não identificado'}</li>
            </ul>
            <Link to={`/attack-surface?audit=${selected}`} className="mt-3 inline-block text-[12px] text-tech hover:underline">ver mapa da superfície de ataque →</Link>
          </Panel>
          <Panel eyebrow="IA (opcional)" title={<span className="flex items-center gap-2"><Sparkles size={15} className="text-ai" />Diagnóstico ofensivo em texto</span>}>
            <p className="text-[12px] text-muted">A IA redige o diagnóstico (red team analítico) sobre os caminhos acima. Metadados por padrão; nunca executa ataques nem gera exploits.</p>
            <div className="mt-3 space-y-2">
              <Toggle checked={code && codeAllowed} onChange={setCode} disabled={!codeAllowed} label="Incluir trechos de código (mascarados)" hint={codeAllowed ? undefined : 'Bloqueado em Settings › Privacidade.'} />
              <Button variant="primary" icon={<Sparkles size={14} />} className="w-full" loading={busy} disabled={!aiReady} onClick={genNarrative}>{aiReady ? 'Gerar diagnóstico' : 'Configure um provedor de IA'}</Button>
            </div>
            {narrative && <div className="mt-3 rounded-xl border border-line bg-ink-950 p-3"><SafeMarkdown text={narrative.text} />
              <div className="mono mt-2 text-[10px] text-dim">{narrative.usage?.provider}/{narrative.usage?.model} · {narrative.usage?.prompt_tokens}+{narrative.usage?.completion_tokens} tokens{narrative.verification?.code_sent ? ' · com código mascarado' : ''}</div>
              {(narrative.verification?.unknown_ids?.length > 0 || narrative.verification?.unknown_files?.length > 0) &&
                <Notice tone="warn" icon={<AlertTriangle size={13} />}>Citações não encontradas na auditoria: {[...narrative.verification.unknown_ids, ...narrative.verification.unknown_files].join(', ')}.</Notice>}
            </div>}
          </Panel>
        </div>
      </div>
      <div className="mt-4"><Notice>{data.methodology}</Notice></div>
    </div>
  )
}
