import { Link } from 'react-router-dom'
import { EyeOff, KeyRound, RotateCcw, ShieldOff } from 'lucide-react'
import { useApi } from '../lib/hooks'
import { AuditPicker, NoAudits, useAuditSelection } from '../components/AuditPicker'
import { Confidence, Empty, Loading, Notice, PageHeader, Panel, SeverityBadge, Stat, StatePill } from '../components/ui'

const TYPE = (f: any) => {
  const t = `${f.rule} ${f.title} ${f.file}`.toLowerCase()
  if (f.rule === 'CIS-SEC-002') return 'Arquivo de ambiente'
  if (/private|rsa|ssh/.test(t)) return 'Chave privada'
  if (/aws|akia/.test(t)) return 'Credencial de nuvem'
  if (/database|postgres|mysql|mongo|connection/.test(t)) return 'String de conexão'
  if (/token|ghp|github|jwt/.test(t)) return 'Token'
  if (/password|senha/.test(t)) return 'Senha'
  return 'Credencial / chave de API'
}

export default function Secrets() {
  const { audits, selected, select, loading } = useAuditSelection()
  const { data: audit } = useApi<any>(selected ? `/audits/${selected}` : null, [selected])
  if (!audits.length) return <><PageHeader eyebrow="11 / Secrets Inspector" title="Credenciais expostas" /><NoAudits loading={loading} /></>
  if (!audit) return <Loading />
  const items = (audit.result.findings || []).filter((f: any) => f.category === 'Credenciais')
  const files = new Set(items.map((f: any) => f.file))
  const byType: Record<string, number> = {}
  items.forEach((f: any) => { byType[TYPE(f)] = (byType[TYPE(f)] || 0) + 1 })
  const tools = (audit.result.tools || []).filter((t: any) => ['gitleaks', 'trivy'].includes(t.tool))

  return (
    <div>
      <PageHeader eyebrow="11 / Secrets Inspector" title="Credenciais potencialmente expostas" subtitle="Valores sensíveis nunca são armazenados, exibidos ou testados contra serviços externos."
        actions={<AuditPicker audits={audits} selected={selected} onSelect={select} />} />
      <div className="grid grid-cols-2 gap-4 md:grid-cols-4">
        <Stat label="Ocorrências" value={items.length} accent="#EF4444" icon={<KeyRound size={15} />} />
        <Stat label="Arquivos" value={files.size} accent="#F97316" />
        <Stat label="Abertas" value={items.filter((f: any) => !['FALSE_POSITIVE', 'FIXED'].includes(f.status)).length} accent="#FACC15" />
        <Stat label="Gitleaks / Trivy" value={tools.length ? tools.map((t: any) => t.status === 'completed' ? '✓' : '—').join(' ') : 'n/a'} accent="#A78BFA" hint={tools.length ? tools.map((t: any) => `${t.tool}: ${t.status}`).join(' · ') : 'fora do plano'} />
      </div>
      <div className="mt-4 grid gap-4 xl:grid-cols-[1.7fr_1fr]">
        <Panel eyebrow="Ocorrências" title="Possíveis credenciais" pad={false}>
          {items.length === 0 ? <Empty title="Nenhuma credencial detectada" icon={<ShieldOff size={22} />}>Segredos ofuscados, codificados ou no histórico Git podem não ser detectados.</Empty> : (
            <table className="tbl"><thead><tr><th>Tipo</th><th>Local</th><th>Valor</th><th>Fonte</th><th>Confiança</th><th>Estado</th></tr></thead>
              <tbody>{items.map((f: any) => (
                <tr key={f.id}>
                  <td><div className="flex items-center gap-2"><SeverityBadge sev={f.severity} compact /><span className="text-[12.5px]">{TYPE(f)}</span></div></td>
                  <td><Link className="mono text-[11.5px] text-tech hover:underline" to={`/audits/${selected}/findings/${f.id}`}>{f.file}:{f.line}</Link></td>
                  <td><span className="mono inline-flex items-center gap-1 rounded bg-ink-700 px-2 py-0.5 text-[11px] text-muted"><EyeOff size={11} />••••••••</span></td>
                  <td className="mono text-[11px] text-muted">{(f.sources || [f.scanner]).join(', ')}</td>
                  <td><Confidence value={f.confidence} /></td><td><StatePill state={f.status} /></td>
                </tr>))}</tbody></table>
          )}
        </Panel>
        <div className="space-y-4">
          <Panel eyebrow="Classificação" title="Por tipo">
            {Object.entries(byType).map(([k, v]) => <div key={k} className="flex justify-between py-0.5 text-[12.5px]"><span className="text-muted">{k}</span><span className="mono">{v}</span></div>)}
            {!items.length && <p className="text-xs text-dim">—</p>}
          </Panel>
          <Panel eyebrow="Resposta" title="Procedimento recomendado">
            <ol className="space-y-2 text-[12.5px] text-[#cbd5e1]">
              <li className="flex gap-2"><RotateCcw size={14} className="mt-0.5 shrink-0 text-cyber" /><span><strong>Revogue e rotacione</strong> a credencial no provedor. Remover do código não invalida cópias já expostas.</span></li>
              <li className="flex gap-2"><span className="mono w-3.5 text-center text-cyber">2</span>Mova o valor para variável de ambiente ou gestor de segredos (Vault, AWS/GCP Secret Manager).</li>
              <li className="flex gap-2"><span className="mono w-3.5 text-center text-cyber">3</span>Remova do histórico Git (git filter-repo) se o repositório for compartilhado.</li>
              <li className="flex gap-2"><span className="mono w-3.5 text-center text-cyber">4</span>Adicione varredura de segredos em pre-commit e CI.</li>
            </ol>
          </Panel>
          <Notice tone="warn">Histórico Git não é analisado (snapshot). Arquivos de teste/exemplo recebem confiança baixa automaticamente.</Notice>
        </div>
      </div>
    </div>
  )
}
