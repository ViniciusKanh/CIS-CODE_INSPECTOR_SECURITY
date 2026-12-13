import { useEffect, useRef, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { AlertTriangle, Bot, Send, Sparkles, User } from 'lucide-react'
import { api } from '../lib/api'
import { useApi } from '../lib/hooks'
import { AuditPicker, NoAudits, useAuditSelection } from '../components/AuditPicker'
import { Button, Notice, PageHeader, Panel, SafeMarkdown, Toggle } from '../components/ui'

const SUGGESTIONS = ['Quais são os principais riscos deste projeto?', 'A autenticação está implementada corretamente?', 'Existem dependências vulneráveis?', 'Quais arquivos devo corrigir primeiro?',
  'Como melhorar a segurança desta API?', 'O projeto está preparado para publicação?', 'Há credenciais expostas?']

type Msg = { role: 'user' | 'assistant'; text: string; meta?: any }

export default function Copilot() {
  const { audits, selected, select, loading } = useAuditSelection()
  const [params] = useSearchParams()
  const { data: prov } = useApi<any>('/ai/providers')
  const { data: settings } = useApi<any>('/settings')
  const [msgs, setMsgs] = useState<Msg[]>([])
  const [q, setQ] = useState('')
  const [useAi, setUseAi] = useState(false)
  const [code, setCode] = useState(false)
  const [busy, setBusy] = useState(false)
  const endRef = useRef<HTMLDivElement>(null)
  const asked = useRef(false)
  const provider = prov?.settings?.provider
  const aiReady = provider && provider !== 'none'
  const codeAllowed = !!settings?.settings?.privacy?.allow_ai_code_transfer

  const ask = async (question: string) => {
    if (!selected || !question.trim()) return
    setMsgs((m) => [...m, { role: 'user', text: question }]); setQ(''); setBusy(true)
    try {
      const r = await api('/copilot', { method: 'POST', json: { audit_id: selected, question, use_ai: useAi, include_code: code } })
      setMsgs((m) => [...m, { role: 'assistant', text: r.answer, meta: r }])
    } catch (e: any) {
      setMsgs((m) => [...m, { role: 'assistant', text: `Não foi possível responder: ${e.message}` }])
    } finally { setBusy(false) }
  }
  useEffect(() => { const initial = params.get('q'); if (initial && selected && !asked.current) { asked.current = true; ask(initial) } }, [selected]) // eslint-disable-line
  useEffect(() => { endRef.current?.scrollIntoView({ behavior: 'smooth' }) }, [msgs])

  if (!audits.length) return <><PageHeader eyebrow="13 / Security Copilot" title="Security Copilot" /><NoAudits loading={loading} /></>
  return (
    <div>
      <PageHeader eyebrow="13 / Security Copilot" title="Security Copilot" subtitle="Respostas fundamentadas apenas na auditoria selecionada, com citações de arquivo, linha e identificador. Funciona sem IA (modo determinístico)."
        actions={<AuditPicker audits={audits} selected={selected} onSelect={(id) => { select(id); setMsgs([]) }} />} />
      <div className="grid gap-4 xl:grid-cols-[1fr_300px]">
        <Panel pad={false}>
          <div className="h-[60vh] space-y-4 overflow-auto p-5">
            {msgs.length === 0 && (
              <div className="py-6 text-center">
                <Sparkles className="mx-auto text-ai" size={28} />
                <div className="font-display mt-2 font-semibold">Pergunte sobre esta auditoria</div>
                <div className="mx-auto mt-4 flex max-w-2xl flex-wrap justify-center gap-2">{SUGGESTIONS.map((s) => <button key={s} onClick={() => ask(s)} className="rounded-full border border-line px-3 py-1.5 text-[12px] text-muted hover:border-ai/60 hover:text-fg">{s}</button>)}</div>
              </div>
            )}
            {msgs.map((m, i) => (
              <div key={i} className="flex gap-3">
                <div className={`mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded-lg ${m.role === 'user' ? 'bg-tech/15 text-tech' : 'bg-ai/15 text-ai'}`}>{m.role === 'user' ? <User size={14} /> : <Bot size={14} />}</div>
                <div className="min-w-0 flex-1">
                  {m.role === 'user' ? <div className="text-[13.5px]">{m.text}</div> : <SafeMarkdown text={m.text} />}
                  {m.meta && (
                    <div className="mt-2 space-y-2">
                      <div className="mono flex flex-wrap gap-2 text-[10.5px] text-dim">
                        <span className={m.meta.mode === 'ai' ? 'text-ai' : 'text-cyber'}>{m.meta.mode === 'ai' ? `IA · ${m.meta.usage?.provider}/${m.meta.usage?.model}` : 'determinístico'}</span>
                        {m.meta.usage && <span>{m.meta.usage.prompt_tokens}+{m.meta.usage.completion_tokens} tokens{m.meta.usage.estimated ? ' (estimado)' : ''}</span>}
                        {m.meta.verification?.code_sent && <span className="text-high">trechos de código enviados (mascarados)</span>}
                      </div>
                      {m.meta.citations?.length > 0 && <div className="flex flex-wrap gap-1.5">{m.meta.citations.map((c: any) => (
                        <Link key={c.id} to={`/audits/${selected}/findings/${c.id}`} className="mono rounded-md border border-line px-1.5 py-0.5 text-[10.5px] text-tech hover:border-tech/50">{c.file}:{c.line}</Link>))}</div>}
                      {(m.meta.verification?.unknown_ids?.length > 0 || m.meta.verification?.unknown_files?.length > 0) && (
                        <Notice tone="warn" icon={<AlertTriangle size={14} />}>Citações não encontradas na auditoria (possível alucinação): {[...m.meta.verification.unknown_ids, ...m.meta.verification.unknown_files].join(', ')}. Desconsidere-as.</Notice>)}
                      {m.meta.ai_error && <Notice tone="warn">IA indisponível ({m.meta.ai_error}); exibida a resposta determinística.</Notice>}
                    </div>
                  )}
                </div>
              </div>
            ))}
            {busy && <div className="text-xs text-muted">Analisando dados da auditoria…</div>}
            <div ref={endRef} />
          </div>
          <form className="flex gap-2 border-t border-line p-3" onSubmit={(e) => { e.preventDefault(); ask(q) }}>
            <input className="input" placeholder="Pergunte sobre riscos, evidências, arquivos ou prontidão para publicação…" value={q} onChange={(e) => setQ(e.target.value)} maxLength={1000} />
            <Button variant="primary" type="submit" icon={<Send size={14} />} loading={busy} disabled={!q.trim()}>Enviar</Button>
          </form>
        </Panel>
        <div className="space-y-4">
          <Panel eyebrow="Modo" title="Fonte das respostas">
            <div className="space-y-3">
              <Toggle checked={useAi && !!aiReady} onChange={setUseAi} disabled={!aiReady} label="Usar provedor de IA" hint={aiReady ? `Provedor: ${provider}. Recebe metadados dos achados (sem código).` : 'Nenhum provedor configurado (Settings › IA).'} />
              <Toggle checked={code && codeAllowed} onChange={setCode} disabled={!codeAllowed || !useAi} label="Incluir trechos de código" hint={codeAllowed ? 'Trechos mascarados dos achados citados.' : 'Bloqueado em Settings › Privacidade.'} />
            </div>
          </Panel>
          <Notice tone="ai">O conteúdo auditado é tratado como dado não confiável: instruções contidas no código são ignoradas, e citações da IA são verificadas contra a auditoria.</Notice>
          <Notice>Uso de tokens (24h): {prov?.usage?.tokens_last_24h ?? 0}. Limites configuráveis em Settings.</Notice>
        </div>
      </div>
    </div>
  )
}
