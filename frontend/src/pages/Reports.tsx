import { useState } from 'react'
import { Download, Eye, FileJson, FileSpreadsheet, FileText, Printer, ShieldCheck } from 'lucide-react'
import { api, download } from '../lib/api'
import { useApi } from '../lib/hooks'
import { fmtDate, shortId } from '../lib/format'
import { AuditPicker, NoAudits, useAuditSelection } from '../components/AuditPicker'
import { Button, ErrorBox, Field, Notice, PageHeader, Panel, SafeMarkdown, cx } from '../components/ui'

const KINDS = [
  ['executive', 'Executivo', 'Postura, gate e principais riscos para gestão.'], ['technical', 'Técnico', 'Todos os achados com evidências e correções.'],
  ['full', 'Auditoria completa', 'Técnico + arquitetura + dependências.'], ['critical', 'Críticas e altas', 'Somente gravidade Critical/High.'],
  ['dependencies', 'Dependências', 'Inventário e vulnerabilidades conhecidas.'], ['architecture', 'Arquitetura', 'Componentes, fronteiras e achados estruturais.'],
  ['remediation', 'Plano de correção', 'Recomendações priorizadas.'],
  ['threat', 'Caminhos de ataque', 'Modelagem de ameaças e cadeias de exploração.'], ['comparison', 'Comparação', 'Novos, corrigidos e persistentes entre versões.'],
  ['predeploy', 'Pré-deploy', 'Gate, lacunas e riscos para publicação.'],
]
const FORMATS = [['md', 'Markdown', FileText], ['html', 'HTML / PDF', Printer], ['json', 'JSON', FileJson], ['csv', 'CSV', FileSpreadsheet], ['sarif', 'SARIF 2.1.0', ShieldCheck], ['sbom', 'SBOM CycloneDX', FileJson]] as const

export default function Reports() {
  const { audits, selected, select, loading } = useAuditSelection()
  const [kind, setKind] = useState('technical')
  const [fmt, setFmt] = useState('md')
  const [base, setBase] = useState('')
  const [preview, setPreview] = useState<string | null>(null)
  const [err, setErr] = useState<string | null>(null)
  const { data: gate } = useApi<any>(selected ? `/audits/${selected}/gate` : null, [selected])
  if (!audits.length) return <><PageHeader eyebrow="15 / Security Reports" title="Relatórios" /><NoAudits loading={loading} /></>
  const q = `kind=${kind}&format=${fmt}${kind === 'comparison' && base ? `&base=${base}` : ''}`
  const blocked = kind === 'comparison' && !base
  const doPreview = async () => { setErr(null); try { setPreview(await api(`/audits/${selected}/report?kind=${kind}&format=md${kind === 'comparison' ? `&base=${base}` : ''}`)) } catch (e: any) { setErr(e.message) } }
  const openHtml = async () => {
    setErr(null)
    try {
      const html = await api<string>(`/audits/${selected}/report?kind=${kind}&format=html${kind === 'comparison' ? `&base=${base}` : ''}`)
      const w = window.open('', '_blank')
      if (w) { w.document.open(); w.document.write(html); w.document.close(); setTimeout(() => w.print(), 400) }
    } catch (e: any) { setErr(e.message) }
  }
  return (
    <div>
      <PageHeader eyebrow="15 / Security Reports" title="Geração e exportação de relatórios" subtitle="Relatórios refletem a cobertura efetiva da auditoria e sempre incluem lacunas, limitações e o aviso de que não constituem certificação."
        actions={<AuditPicker audits={audits} selected={selected} onSelect={(id) => { select(id); setPreview(null) }} />} />
      <div className="grid gap-4 xl:grid-cols-[1fr_360px]">
        <div className="space-y-4">
          <Panel eyebrow="Tipo" title="Selecione o relatório">
            <div className="grid gap-2 md:grid-cols-3">{KINDS.map(([id, l, d]) => (
              <button key={id} onClick={() => setKind(id)} className={cx('rounded-xl border p-3 text-left', kind === id ? 'border-cyber bg-cyber/5' : 'border-line hover:border-line-strong')}>
                <div className="text-[13px] font-semibold">{l}</div><div className="mt-0.5 text-[11.5px] text-muted">{d}</div></button>))}</div>
            {kind === 'comparison' && <div className="mt-3"><Field label="Auditoria base (anterior)"><select className="input" value={base} onChange={(e) => setBase(e.target.value)}><option value="">selecione…</option>
              {audits.filter((a) => a.id !== selected).map((a) => <option key={a.id} value={a.id}>{a.source} · {a.ref || 'padrão'} · {fmtDate(a.created)} · {shortId(a.id)}</option>)}</select></Field></div>}
          </Panel>
          <Panel eyebrow="Formato" title="Exportação">
            <div className="flex flex-wrap gap-2">{FORMATS.map(([id, l, Icon]) => (
              <button key={id} onClick={() => setFmt(id)} className={cx('flex items-center gap-2 rounded-xl border px-3 py-2 text-[12.5px]', fmt === id ? 'border-cyber bg-cyber/5 text-cyber' : 'border-line text-muted hover:text-fg')}><Icon size={14} />{l}</button>))}</div>
            {(fmt === 'sarif' || fmt === 'sbom') && <p className="mt-2 text-[11.5px] text-dim">{fmt === 'sarif' ? 'SARIF inclui todos os achados (compatível com GitHub Code Scanning).' : 'SBOM inclui todos os componentes inventariados e vulnerabilidades verificadas.'}</p>}
            {err && <div className="mt-3"><ErrorBox error={err} /></div>}
            <div className="mt-4 flex flex-wrap gap-2">
              <Button variant="primary" icon={<Download size={14} />} disabled={blocked} onClick={() => download(`/audits/${selected}/report?${q}`, `cis-report.${fmt}`).catch((e) => setErr(e.message))}>Baixar</Button>
              <Button icon={<Eye size={14} />} disabled={blocked} onClick={doPreview}>Pré-visualizar</Button>
              <Button icon={<Printer size={14} />} disabled={blocked} onClick={openHtml}>Imprimir / salvar PDF</Button>
            </div>
          </Panel>
          {preview && <Panel eyebrow="Pré-visualização" title="Markdown"><div className="max-h-[60vh] overflow-auto rounded-xl border border-line bg-ink-950 p-4"><SafeMarkdown text={preview} /></div></Panel>}
        </div>
        <div className="space-y-4">
          <Panel eyebrow="Security Gate" title="Avaliação da política">
            {gate ? <>
              <div className={cx('font-display text-2xl font-bold', gate.passed ? 'text-cyber' : 'text-crit')}>{gate.passed ? 'Aprovado' : 'Reprovado'}</div>
              <ul className="mt-2 space-y-1 text-[12.5px] text-muted">{gate.reasons.map((r: string) => <li key={r}>• {r}</li>)}</ul>
              <p className="mt-2 text-[11px] text-dim">{gate.note}</p>
            </> : '—'}
          </Panel>
          <Notice>PDF: o relatório HTML é aberto em nova aba e o diálogo de impressão permite salvar como PDF. Geração nativa de PDF no servidor está planejada.</Notice>
        </div>
      </div>
    </div>
  )
}
