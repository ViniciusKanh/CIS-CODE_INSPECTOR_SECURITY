import { useEffect, useState } from 'react'
import { CalendarClock, GitBranch, Plus, ShieldCheck, Trash2, Webhook } from 'lucide-react'
import { api } from '../lib/api'
import { useApi } from '../lib/hooks'
import { fmtDate } from '../lib/format'
import { Button, Copy, Empty, ErrorBox, Field, Notice, PageHeader, Panel, Toggle } from '../components/ui'

const CI = `# .github/workflows/cis.yml — Security Gate com o CLI do CIS (somente leitura)
name: CIS Security Gate
on: [pull_request]
permissions: { contents: read }
jobs:
  cis:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with: { python-version: '3.12' }
      - run: pip install -r cis/requirements.txt
      - run: git archive --format=zip -o /tmp/src.zip HEAD
      - run: PYTHONPATH=cis/backend python -m cis.cli --zip /tmp/src.zip --authorized --gate --sarif cis.sarif
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with: { sarif_file: cis.sarif }`

export default function Automation() {
  const { data: schedules, reload } = useApi<any[]>('/schedules')
  const { data: projects, reload: reloadProjects } = useApi<any[]>('/projects')
  const { data: settings, reload: reloadSettings } = useApi<any>('/settings')
  const { data: diag } = useApi<any>('/system/diagnostics')
  const { data: notes } = useApi<any[]>('/notifications')
  const repoProjects = (projects || []).filter((p) => p.source_type === 'repo')
  const [form, setForm] = useState({ project_id: '', interval_hours: 24, profile: 'quick' })
  const [gate, setGate] = useState<any>(null)
  const [err, setErr] = useState<string | null>(null)
  const [ok, setOk] = useState<string | null>(null)
  useEffect(() => { if (settings) setGate(settings.settings.gate) }, [settings])

  const create = async () => { setErr(null); try { await api('/schedules', { method: 'POST', json: form }); reload() } catch (e: any) { setErr(e.message) } }
  const toggle = async (s: any) => { await api(`/schedules/${s.id}?enabled=${!s.enabled}`, { method: 'PATCH' }); reload() }
  const del = async (s: any) => { await api(`/schedules/${s.id}`, { method: 'DELETE' }); reload() }
  const saveGate = async () => { setErr(null); try { await api('/settings/gate', { method: 'PUT', json: gate }); setOk('Política salva.'); reloadSettings(); setTimeout(() => setOk(null), 1500) } catch (e: any) { setErr(e.message) } }
  const setAutomation = async (p: any, key: string, value: any) => {
    const cfg = { ...(p.config || {}), automation: { ...(p.config?.automation || {}), [key]: value } }
    await api(`/projects/${p.id}`, { method: 'PATCH', json: { config: cfg } }); reloadProjects()
  }

  return (
    <div>
      <PageHeader eyebrow="17 / Security Automation" title="Automação DevSecOps" subtitle="Agendamentos, Security Gates, webhooks do GitHub e integração com CI/CD — sempre com permissões de leitura e escopo configurável." />
      {err && <div className="mb-4"><ErrorBox error={err} /></div>}
      <div className="grid gap-4 xl:grid-cols-2">
        <Panel eyebrow="Agendamentos" title={<span className="flex items-center gap-2"><CalendarClock size={15} />Auditorias periódicas e monitoramento de dependências</span>}>
          {repoProjects.length === 0 ? <Notice>Cadastre um projeto de repositório remoto para agendar auditorias.</Notice> : (
            <div className="grid grid-cols-[1fr_110px_150px_auto] items-end gap-2">
              <Field label="Projeto"><select className="input" value={form.project_id} onChange={(e) => setForm({ ...form, project_id: e.target.value })}><option value="">selecione…</option>{repoProjects.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}</select></Field>
              <Field label="A cada (h)"><input type="number" min={1} max={720} className="input" value={form.interval_hours} onChange={(e) => setForm({ ...form, interval_hours: Number(e.target.value) })} /></Field>
              <Field label="Perfil"><select className="input" value={form.profile} onChange={(e) => setForm({ ...form, profile: e.target.value })}><option value="quick">Quick</option><option value="standard">Standard</option><option value="dependency">Dependency Audit</option><option value="secrets">Secrets Audit</option><option value="deep">Deep</option></select></Field>
              <Button variant="primary" icon={<Plus size={14} />} disabled={!form.project_id} onClick={create}>Agendar</Button>
            </div>
          )}
          <div className="mt-4 space-y-2">
            {(schedules || []).length === 0 ? <Empty title="Nenhum agendamento" /> : schedules!.map((s) => (
              <div key={s.id} className="flex items-center justify-between gap-3 rounded-xl border border-line p-3 text-[12.5px]">
                <div><div className="font-medium">{s.project_name}</div><div className="mono text-[10.5px] text-dim">a cada {s.interval_hours}h · {s.profile} · próxima {fmtDate(s.next_run)} · última {fmtDate(s.last_run)}</div></div>
                <div className="flex items-center gap-2"><Toggle checked={!!s.enabled} onChange={() => toggle(s)} label="" /><button onClick={() => del(s)} className="text-dim hover:text-crit" aria-label="Excluir"><Trash2 size={14} /></button></div>
              </div>))}
          </div>
          <p className="mt-3 text-[11px] text-dim">O agendador roda no processo local do CIS (verificação a cada 30 s); auditorias perdidas com o serviço desligado são executadas na próxima verificação.</p>
        </Panel>
        <Panel eyebrow="Security Gate" title={<span className="flex items-center gap-2"><ShieldCheck size={15} />Política de aprovação</span>}>
          {gate && <div className="space-y-3">
            <div className="grid grid-cols-3 gap-2">
              {[['max_critical', 'Máx. Critical'], ['max_high', 'Máx. High'], ['max_medium', 'Máx. Medium']].map(([k, l]) => (
                <Field key={k} label={l} hint="-1 = sem limite"><input type="number" min={-1} className="input" value={gate[k]} onChange={(e) => setGate({ ...gate, [k]: Number(e.target.value) })} /></Field>))}
            </div>
            <Field label="Confiança mínima considerada"><select className="input" value={gate.min_confidence} onChange={(e) => setGate({ ...gate, min_confidence: e.target.value })}><option value="LOW">Baixa</option><option value="MEDIUM">Média</option><option value="HIGH">Alta</option></select></Field>
            <div className="flex items-center justify-between"><span className="text-[11.5px] text-dim">Considera achados abertos; falsos positivos, riscos aceitos e corrigidos são excluídos.</span><Button variant="primary" onClick={saveGate}>{ok || 'Salvar política'}</Button></div>
          </div>}
        </Panel>
        <Panel eyebrow="Webhooks" title={<span className="flex items-center gap-2"><Webhook size={15} />GitHub push / pull request</span>}>
          <Notice tone={diag?.webhook_enabled ? 'ok' : 'warn'}>{diag?.webhook_enabled ? 'Webhook ativo em POST /api/webhooks/github com verificação HMAC SHA-256.' : 'Webhook desativado: defina CIS_GITHUB_WEBHOOK_SECRET no servidor. O endpoint exige assinatura X-Hub-Signature-256 válida.'}</Notice>
          <div className="mt-3 space-y-2">{repoProjects.map((p) => (
            <div key={p.id} className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-line p-3">
              <span className="flex items-center gap-2 text-[12.5px]"><GitBranch size={13} className="text-dim" />{p.name}</span>
              <div className="flex flex-wrap items-center gap-4">
                <Toggle checked={!!p.config?.automation?.on_push} onChange={(v) => setAutomation(p, 'on_push', v)} label={<span className="text-xs">push</span>} />
                <Toggle checked={!!p.config?.automation?.on_pull_request} onChange={(v) => setAutomation(p, 'on_pull_request', v)} label={<span className="text-xs">pull request</span>} />
                <select className="input !w-auto !py-1 text-xs" value={p.config?.automation?.profile || 'quick'} onChange={(e) => setAutomation(p, 'profile', e.target.value)}><option value="quick">quick</option><option value="standard">standard</option><option value="secrets">secrets</option></select>
              </div>
            </div>))}
            {repoProjects.length === 0 && <p className="text-xs text-dim">Nenhum projeto de repositório.</p>}
          </div>
          <p className="mt-3 text-[11px] text-dim">O CIS roda em 127.0.0.1; para receber webhooks é necessário um túnel ou proxy autenticado sob sua responsabilidade. Repositórios privados exigem token somente leitura.</p>
        </Panel>
        <Panel eyebrow="CI/CD" title="Integração em pipeline" actions={<Copy text={CI} />}>
          <pre className="mono max-h-80 overflow-auto rounded-xl border border-line bg-ink-950 p-3 text-[11.5px] text-[#cbd5e1]">{CI}</pre>
          <p className="mt-2 text-[11px] text-dim">O CLI retorna código 1 quando o gate reprova e 2 em erro de ingestão. Código 0 não é certificação de segurança.</p>
        </Panel>
      </div>
      <Panel className="mt-4" eyebrow="Notificações" title="Eventos de automação">
        {(notes || []).length === 0 ? <Empty title="Sem notificações" /> : notes!.slice(0, 15).map((n) => (
          <div key={n.id} className="flex justify-between border-b border-line/60 py-2 text-[12.5px] last:border-0"><span><span className={n.level === 'error' ? 'text-high' : 'text-fg'}>{n.title}</span><span className="ml-2 text-muted">{n.message}</span></span><span className="mono text-[10.5px] text-dim">{fmtDate(n.at)}</span></div>))}
      </Panel>
    </div>
  )
}
