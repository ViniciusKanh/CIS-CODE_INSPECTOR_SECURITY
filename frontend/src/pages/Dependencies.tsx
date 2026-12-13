import { useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import { Download, Package, ShieldAlert } from 'lucide-react'
import { download } from '../lib/api'
import { useApi } from '../lib/hooks'
import { AuditPicker, NoAudits, useAuditSelection } from '../components/AuditPicker'
import { Button, Empty, Loading, Notice, PageHeader, Panel, SeverityBadge, Stat, Tabs } from '../components/ui'

export default function Dependencies() {
  const { audits, selected, select, loading } = useAuditSelection()
  const { data: audit } = useApi<any>(selected ? `/audits/${selected}` : null, [selected])
  const [tab, setTab] = useState<'all' | 'direct' | 'transitive' | 'unpinned'>('all')
  const [q, setQ] = useState('')
  const deps = audit?.result?.dependencies
  const vulnFindings = useMemo(() => (audit?.result?.findings || []).filter((f: any) => f.category === 'Dependências'), [audit])
  const vulnByPkg = useMemo(() => {
    const m: Record<string, any[]> = {}
    for (const v of deps?.vulnerabilities || []) (m[`${v.ecosystem}:${v.package}@${v.version}`] ||= []).push(v)
    return m
  }, [deps])
  if (!audits.length) return <><PageHeader eyebrow="10 / Dependency Intelligence" title="Cadeia de suprimentos" /><NoAudits loading={loading} /></>
  if (!audit) return <Loading />
  const comps = (deps?.components || []).filter((c: any) => (tab === 'all' || (tab === 'direct' ? c.direct : tab === 'transitive' ? !c.direct : !c.pinned)) && (!q || c.name.toLowerCase().includes(q.toLowerCase())))
  const st = deps?.stats || {}
  const osvLabel: Record<string, string> = { completed: 'consultado', skipped: 'não autorizado (rede)', not_run: 'não executado neste perfil', failed: 'falhou' }

  return (
    <div>
      <PageHeader eyebrow="10 / Dependency Intelligence" title="Cadeia de suprimentos" subtitle="Inventário extraído de manifestos e lockfiles sem instalar nada. Vulnerabilidades somente de fontes verificáveis (OSV e scanners executados)."
        actions={<>
          <AuditPicker audits={audits} selected={selected} onSelect={select} />
          <Button icon={<Download size={14} />} onClick={() => download(`/audits/${selected}/report?kind=dependencies&format=sbom`, 'sbom.cdx.json')}>SBOM CycloneDX</Button>
        </>} />
      <div className="grid grid-cols-2 gap-4 md:grid-cols-5">
        <Stat label="Componentes" value={st.total ?? 0} accent="#38BDF8" />
        <Stat label="Diretas" value={st.direct ?? 0} accent="#00E5A0" />
        <Stat label="Transitivas" value={st.transitive ?? 0} accent="#A78BFA" />
        <Stat label="Sem versão fixa" value={st.unpinned ?? 0} accent="#FACC15" hint="não consultadas" />
        <Stat label="Vulnerabilidades" value={deps?.osv === 'completed' || vulnFindings.length ? vulnFindings.length : '—'} accent="#F97316" hint={`OSV: ${osvLabel[deps?.osv] || deps?.osv}`} />
      </div>
      {deps?.osv !== 'completed' && <div className="mt-4"><Notice tone="warn">A correlação com vulnerabilidades conhecidas não foi executada nesta auditoria ({osvLabel[deps?.osv] || deps?.osv}). Habilite "Permitir rede" em Settings › Privacidade e use o perfil Deep Security Audit ou Dependency Audit. Nenhuma CVE é inferida sem consulta.</Notice></div>}

      <div className="mt-4 grid gap-4 xl:grid-cols-[1.6fr_1fr]">
        <Panel eyebrow="Inventário" title="Componentes" pad={false} actions={<div className="flex gap-2"><input className="input !w-40 !py-1 text-xs" placeholder="filtrar…" value={q} onChange={(e) => setQ(e.target.value)} />
          <Tabs value={tab} onChange={setTab} items={[{ id: 'all', label: 'Todas' }, { id: 'direct', label: 'Diretas' }, { id: 'transitive', label: 'Transitivas' }, { id: 'unpinned', label: 'Sem fixação' }]} /></div>}>
          {comps.length === 0 ? <Empty title="Nenhum componente" icon={<Package size={22} />}>Manifestos suportados: requirements*.txt, pyproject.toml, poetry.lock, uv.lock, package.json, package-lock.json, go.mod, pom.xml, Cargo.lock, composer.lock, Gemfile.lock.</Empty> : (
            <div className="max-h-[560px] overflow-auto"><table className="tbl">
              <thead><tr><th>Pacote</th><th>Versão</th><th>Ecossistema</th><th>Tipo</th><th>Licença</th><th>Manifesto</th><th>Vulns</th></tr></thead>
              <tbody>{comps.map((c: any, i: number) => {
                const v = vulnByPkg[`${c.ecosystem}:${c.name}@${c.version}`] || []
                return (
                  <tr key={i}><td className="mono text-[12px]">{c.name}</td><td className="mono text-[12px]">{c.version || '—'}{!c.pinned && <span className="ml-1 text-[10px] text-medium">intervalo</span>}</td>
                    <td className="text-[12px]">{c.ecosystem}</td><td className="text-[12px]">{c.direct ? 'direta' : 'transitiva'}{c.dev ? ' · dev' : ''}</td>
                    <td className="text-[12px] text-muted">{c.license || 'não identificada'}</td><td className="mono text-[11px] text-dim">{c.manifest}{c.line ? `:${c.line}` : ''}</td>
                    <td>{v.length ? <span className="flex items-center gap-1 text-high"><ShieldAlert size={13} />{v.length}</span> : <span className="text-dim">—</span>}</td></tr>)
              })}</tbody></table></div>
          )}
        </Panel>
        <div className="space-y-4">
          <Panel eyebrow="Vulnerabilidades" title="Conhecidas e verificadas">
            {vulnFindings.length === 0 ? <Empty title="Nenhuma vulnerabilidade registrada">{deps?.osv === 'completed' ? 'Nenhuma correspondência encontrada no OSV para as versões fixadas.' : 'Consulta não executada.'}</Empty> : (
              <div className="max-h-[380px] space-y-2 overflow-auto">{vulnFindings.map((f: any) => (
                <Link key={f.id} to={`/audits/${selected}/findings/${f.id}`} className="block rounded-xl border border-line p-2.5 hover:border-line-strong">
                  <div className="flex items-center gap-2"><SeverityBadge sev={f.severity} compact /><span className="mono text-[10.5px] text-dim">{f.rule.replace(/^(OSV|TRIVY|NPM|PIPAUDIT)-/, '')}{f.cve ? ` · ${f.cve}` : ''}</span></div>
                  <div className="mt-1 text-[12.5px]">{f.title}</div><div className="mt-0.5 text-[11.5px] text-cyber">{f.remediation}</div>
                </Link>))}</div>
            )}
          </Panel>
          <Panel eyebrow="Manifestos" title="Arquivos analisados">
            {(deps?.manifests || []).map((m: any) => <div key={m.file} className="flex justify-between text-[12px]"><span className="mono text-tech">{m.file}</span><span className="text-muted">{m.components}</span></div>)}
            {!deps?.manifests?.length && <p className="text-xs text-dim">Nenhum manifesto reconhecido.</p>}
          </Panel>
          <Notice>Verificação de versões desatualizadas (comparação com a última versão publicada) e licenças transitivas completas estão planejadas; exigem consulta a registros de pacotes com autorização de rede.</Notice>
        </div>
      </div>
    </div>
  )
}
