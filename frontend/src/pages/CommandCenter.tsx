import { useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { Activity, Bot, Bug, CheckCircle2, FlaskConical, FolderGit2, Info, PlusCircle, Radar, ShieldAlert, Wrench } from 'lucide-react'
import { api, setWorkspace, type Workspace } from '../lib/api'
import { useApi } from '../lib/hooks'
import { ago, fmtDate, scoreColor, SEV_COLOR } from '../lib/format'
import { Button, Empty, ErrorBox, Loading, Notice, PageHeader, Panel, ScoreRing, SeverityBadge, SeverityBar, Stat, StatusDot, cx } from '../components/ui'
import { HBars, SeverityBars, TrendChart } from '../components/charts'

export default function CommandCenter({ ws }: { ws: Workspace }) {
  const { data: d, error, loading, reload } = useApi<any>('/dashboard', [], 6000)
  const [seeding, setSeeding] = useState(false)
  const navigate = useNavigate()

  const seedDemo = async () => {
    setSeeding(true)
    try {
      if (ws !== 'demo') { setWorkspace('demo') }
      const r = await api('/demo/seed', { method: 'POST', headers: { 'X-CIS-Workspace': 'demo' } })
      if (ws !== 'demo') { window.location.assign('/live/' + r.audits[0]); return }
      navigate('/live/' + r.audits[0])
    } catch (e: any) { alert(e.message) } finally { setSeeding(false) }
  }

  if (loading && !d) return <Loading />
  if (error) return <ErrorBox error={error} onRetry={reload} />
  if (!d) return null
  const trend = (d.trend || []).map((t: any) => ({ label: new Date(t.created).toLocaleString('pt-BR', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' }), score: t.score, high: (t.counts?.CRITICAL || 0) + (t.counts?.HIGH || 0) }))
  const cats = Object.entries(d.categories || {}).map(([name, value]) => ({ name, value: value as number })).sort((a, b) => b.value - a.value).slice(0, 8)
  const empty = d.audits === 0

  return (
    <div>
      <PageHeader eyebrow="01 / Security Command Center" title="Central de operações de segurança"
        subtitle="Visão consolidada da postura de segurança dos projetos auditados, baseada exclusivamente em auditorias executadas neste workspace."
        actions={<>
          {ws === 'demo' && <Button icon={<FlaskConical size={15} />} onClick={seedDemo} loading={seeding}>Regerar demonstração</Button>}
          <Button variant="primary" icon={<PlusCircle size={15} />} onClick={() => navigate('/scan/new')}>Nova auditoria</Button>
        </>} />

      {empty ? (
        <div className="grid gap-5 lg:grid-cols-2">
          <Panel eyebrow="Primeiros passos" title="Nenhuma auditoria neste workspace">
            <p className="mb-4 text-sm text-muted">Envie um ZIP, informe um repositório público (GitHub, GitLab, Bitbucket) ou um arquivo individual. O código é tratado como dado não confiável e nunca é executado.</p>
            <Button variant="primary" icon={<PlusCircle size={15} />} onClick={() => navigate('/scan/new')}>Configurar primeira auditoria</Button>
          </Panel>
          <Panel eyebrow="Modo demonstração" title="Explorar com projetos sintéticos">
            <p className="mb-4 text-sm text-muted">Gera dois projetos fictícios com vulnerabilidades plantadas e os audita com o motor real, em um banco de dados separado e identificado como demonstração.</p>
            <Button icon={<FlaskConical size={15} />} onClick={seedDemo} loading={seeding}>Ativar demonstração</Button>
          </Panel>
        </div>
      ) : (
        <>
          <div className="grid gap-4 xl:grid-cols-[minmax(320px,1.1fr)_2fr]">
            <Panel eyebrow="Postura" title="Indicador de segurança">
              <div className="flex items-center gap-6">
                <ScoreRing value={d.posture} />
                <div className="min-w-0 flex-1 space-y-3">
                  <SeverityBar counts={d.open_by_severity} />
                  <div className="grid grid-cols-5 gap-1.5 text-center">
                    {['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'].map((s) => (
                      <Link key={s} to={`/vulnerabilities?severity=${s}`} className="rounded-lg border border-line py-1.5 hover:border-line-strong">
                        <div className="font-display text-lg font-bold tabular-nums" style={{ color: SEV_COLOR[s] }}>{d.open_by_severity[s]}</div>
                        <div className="mono text-[9px] text-dim">{s.slice(0, 4)}</div>
                      </Link>
                    ))}
                  </div>
                  <p className="flex gap-1.5 text-[11px] leading-snug text-dim"><Info size={13} className="mt-0.5 shrink-0" />Média do indicador heurístico das últimas auditorias. Não é garantia de segurança; depende da cobertura (ver Settings › Metodologia).</p>
                </div>
              </div>
            </Panel>
            <div className="grid grid-cols-2 gap-4 md:grid-cols-3">
              <Stat label="Projetos" value={d.projects} icon={<FolderGit2 size={15} />} accent="#38BDF8" hint="monitorados" />
              <Stat label="Auditorias" value={d.audits} icon={<Activity size={15} />} accent="#A78BFA" hint={d.running ? `${d.running} em andamento` : 'nenhuma em andamento'} />
              <Stat label="Abertas" value={d.open_total} icon={<Bug size={15} />} accent="#F97316" hint="última auditoria por projeto" />
              <Stat label="Corrigidas" value={d.fixed_total} icon={<CheckCircle2 size={15} />} accent="#00E5A0" hint="estado FIXED" />
              <Stat label="Em correção" value={d.status_facets?.IN_REMEDIATION || 0} icon={<Wrench size={15} />} accent="#38BDF8" hint="patches aprovados" />
              <Stat label="Falsos positivos" value={d.status_facets?.FALSE_POSITIVE || 0} icon={<ShieldAlert size={15} />} accent="#94A3B8" hint="com justificativa" />
            </div>
          </div>

          <div className="mt-4 grid gap-4 lg:grid-cols-3">
            <Panel eyebrow="Gravidade" title="Vulnerabilidades abertas"><SeverityBars counts={d.open_by_severity} /></Panel>
            <Panel eyebrow="Histórico" title="Evolução do risco">{trend.length > 1 ? <TrendChart data={trend} /> : <Empty title="Histórico insuficiente">Execute ao menos duas auditorias para ver a evolução.</Empty>}</Panel>
            <Panel eyebrow="Categorias" title="Distribuição (última auditoria)">{cats.length ? <HBars data={cats} /> : <Empty title="Sem achados" />}</Panel>
          </div>

          <div className="mt-4 grid gap-4 lg:grid-cols-3">
            <Panel eyebrow="Cobertura" title="Cobertura da última análise" actions={d.coverage && <Link className="text-xs text-tech hover:underline" to={`/live/${d.coverage.audit_id}`}>detalhes</Link>}>
              {d.coverage ? (
                <div className="space-y-3 text-[13px]">
                  <div className="flex items-baseline justify-between"><span className="text-muted">Arquivos inspecionados</span><span className="mono">{d.coverage.scanned}/{d.coverage.discovered}</span></div>
                  <div className="h-1.5 rounded-full bg-ink-700"><div className="h-1.5 rounded-full bg-cyber" style={{ width: `${Math.round((d.coverage.score.file_coverage || 0) * 100)}%` }} /></div>
                  <div className="flex flex-wrap gap-1.5">{d.coverage.tools.map((t: any) => <span key={t.tool} className="rounded-md border border-line px-2 py-0.5 text-[11px]"><StatusDot status={t.status} label={t.tool} /></span>)}</div>
                  <ul className="space-y-1 text-[11.5px] text-dim">{d.coverage.gaps.map((g: string) => <li key={g}>• {g}</li>)}</ul>
                </div>
              ) : <Empty title="Sem auditoria concluída" />}
            </Panel>
            <Panel eyebrow="Agentes" title="Estado dos agentes" actions={<Link className="text-xs text-tech hover:underline" to="/agents">central</Link>}>
              <div className="grid grid-cols-2 gap-1.5">
                {d.agents.map((a: any) => (
                  <div key={a.id} className="flex items-center justify-between rounded-lg border border-line/70 px-2 py-1.5 text-[11.5px]">
                    <span className="truncate pr-1" title={a.name}>{a.name.replace(' Inspector', '')}</span>
                    <StatusDot status={a.last_status === 'completed' ? 'completed' : a.last_status === 'not_selected' ? 'idle' : a.last_status} label="" />
                  </div>
                ))}
              </div>
            </Panel>
            <Panel eyebrow="Scanners" title="Ferramentas de segurança" actions={<Link className="text-xs text-tech hover:underline" to="/settings">configurar</Link>}>
              <div className="space-y-1.5">
                {d.scanners.map((s: any) => (
                  <div key={s.name} className="flex items-center justify-between text-[12.5px]">
                    <span className="mono">{s.name}<span className="ml-2 text-[10.5px] text-dim">{s.kind}</span></span>
                    <StatusDot status={!s.integrated ? 'skipped' : s.available ? 'completed' : 'unavailable'} label={!s.integrated ? 'não integrado' : s.available ? 'disponível' : 'indisponível'} />
                  </div>
                ))}
              </div>
            </Panel>
          </div>

          <div className="mt-4 grid gap-4 lg:grid-cols-3">
            <Panel eyebrow="Risco" title="Projetos com maior risco">
              {d.risky_projects.length === 0 ? <Empty title="Sem projetos avaliados" /> : d.risky_projects.map((p: any) => (
                <Link key={p.id} to={`/projects/${p.id}`} className="mb-2 block rounded-xl border border-line p-3 hover:border-line-strong">
                  <div className="flex items-center justify-between gap-2"><span className="truncate text-[13px] font-medium">{p.name}</span><span className="font-display font-bold" style={{ color: scoreColor(p.last_audit.score) }}>{p.last_audit.score}</span></div>
                  <div className="mt-2"><SeverityBar counts={p.last_audit.counts} /></div>
                  <div className="mono mt-1.5 text-[10.5px] text-dim">última auditoria {ago(p.last_audit.created)}</div>
                </Link>
              ))}
            </Panel>
            <Panel eyebrow="Prioridades" title="Recomendações prioritárias" actions={<Link className="text-xs text-tech hover:underline" to="/remediation">remediation</Link>}>
              {d.recommendations.length === 0 ? <Empty title="Sem recomendações" /> : d.recommendations.map((r: any) => (
                <div key={r.rule} className="mb-2.5 rounded-xl border border-line p-3">
                  <div className="flex items-center gap-2"><SeverityBadge sev={r.severity} compact /><span className="mono text-[10.5px] text-dim">{r.priority} · {r.rule} · {r.occurrences}×</span></div>
                  <div className="mt-1.5 text-[13px] font-medium">{r.title}</div>
                  <div className="mt-1 line-clamp-2 text-[12px] text-muted">{r.remediation}</div>
                </div>
              ))}
            </Panel>
            <Panel eyebrow="Atividade" title="Atividade recente">
              <div className="max-h-[360px] space-y-2 overflow-auto pr-1">
                {d.recent.length === 0 && <Empty title="Sem eventos" />}
                {d.recent.map((e: any) => (
                  <Link key={e.id} to={`/live/${e.audit_id}`} className="flex gap-2.5 rounded-lg p-1.5 text-[12px] hover:bg-ink-800">
                    <span className={cx('mt-1 h-1.5 w-1.5 shrink-0 rounded-full', e.kind === 'error' ? 'bg-crit' : e.kind === 'finding' ? 'bg-high' : e.kind === 'tool' ? 'bg-ai' : 'bg-cyber')} />
                    <span className="min-w-0"><span className="line-clamp-2 text-[#cbd5e1]">{e.message}</span><span className="mono text-[10px] text-dim">{e.agent || 'sistema'} · {ago(e.at)}</span></span>
                  </Link>
                ))}
              </div>
            </Panel>
          </div>
          {d.running > 0 && <div className="mt-4"><Notice icon={<Radar size={15} />}>{d.running} auditoria(s) em andamento — acompanhe em <Link to="/live" className="underline">Live Inspection</Link>.</Notice></div>}
          <div className="mt-4"><Notice icon={<Bot size={15} />} tone="ai">Atualizado {fmtDate(new Date().toISOString())}. Todos os números derivam de execuções registradas; ferramentas indisponíveis aparecem como tal e nunca têm resultados simulados.</Notice></div>
        </>
      )}
    </div>
  )
}
