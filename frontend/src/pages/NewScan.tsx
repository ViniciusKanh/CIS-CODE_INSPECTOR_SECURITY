import { useEffect, useMemo, useState } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import { Bot, Check, ChevronLeft, ChevronRight, FileCode2, FileArchive, FolderOpen, FolderGit2, GitBranch, Globe, Lock, Rocket, ShieldCheck, Sparkles } from 'lucide-react'
import { api, getWorkspace, type Workspace } from '../lib/api'
import { useApi } from '../lib/hooks'
import { Button, ErrorBox, Field, Loading, Notice, PageHeader, Panel, StatusDot, Toggle, cx } from '../components/ui'

const STEPS = ['Origem', 'Versão', 'Escopo', 'Agentes', 'Scanners', 'IA', 'Revisão']
const DETECTION = ['Static Code Inspector', 'Authentication Inspector', 'Authorization Inspector', 'API Security Inspector', 'Database Inspector', 'Dependency Inspector',
  'Secrets Inspector', 'Infrastructure Inspector', 'Privacy Inspector', 'AI Security Inspector', 'Quality Inspector']

export default function NewScan({ ws }: { ws: Workspace }) {
  const navigate = useNavigate()
  const [params] = useSearchParams()
  const { data: profiles } = useApi<any[]>('/profiles')
  const { data: scanners } = useApi<any[]>('/scanners')
  const { data: settings } = useApi<any>('/settings')
  const { data: projects } = useApi<any[]>('/projects')
  const { data: diag } = useApi<any>('/system/diagnostics')
  const [step, setStep] = useState(0)
  const [kind, setKind] = useState<'repo' | 'zip' | 'file' | 'local'>('repo')
  const [url, setUrl] = useState('')
  const [ref, setRef] = useState('')
  const [file, setFile] = useState<File | null>(null)
  const [localPath, setLocalPath] = useState('')
  const [name, setName] = useState('')
  const [projectId, setProjectId] = useState(params.get('project') || '')
  const [profile, setProfile] = useState('standard')
  const [agents, setAgents] = useState<string[]>([])
  const [tools, setTools] = useState<string[]>([])
  const [network, setNetwork] = useState(false)
  const [authorized, setAuthorized] = useState(false)
  const [err, setErr] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  const prof = useMemo(() => profiles?.find((p) => p.id === profile), [profiles, profile])
  useEffect(() => { if (prof) { setAgents(prof.agents); setTools(prof.scanners) } }, [prof])
  useEffect(() => {
    const p = projects?.find((x) => x.id === projectId)
    if (p) { setName(p.name); if (p.source_type === 'repo') { setKind('repo'); setUrl(p.source_url); setRef(p.default_ref) } else if (p.source_type === 'zip' || p.source_type === 'file') setKind(p.source_type) }
  }, [projectId, projects])

  const netAllowed = !!settings?.settings?.privacy?.allow_network
  const custom = profile === 'custom'
  const sourceOk = kind === 'repo' ? /^https:\/\/(github\.com|gitlab\.com|bitbucket\.org)\/.+/.test(url.trim()) : kind === 'local' ? !!localPath.trim() : !!file
  const canNext = step === 0 ? sourceOk : true

  const start = async () => {
    setBusy(true); setErr(null)
    try {
      let r: any
      if (kind === 'zip' || kind === 'file') {
        const q = new URLSearchParams({ profile, allow_network: String(network) })
        if (projectId) q.set('project_id', projectId)
        if (name.trim() && !projectId) q.set('name', name.trim())
        if (kind === 'file') q.set('filename', file!.name)
        if (custom) { q.set('agents', agents.join(',')); q.set('scanners', tools.join(',')) }
        const res = await fetch(`/api/audits/zip?${q}`, { method: 'POST', body: file, headers: { 'X-CIS-Local': '1', 'X-CIS-Authorized': '1', 'X-CIS-Workspace': getWorkspace(), 'Content-Type': kind === 'zip' ? 'application/zip' : 'application/octet-stream' } })
        r = await res.json()
        if (!res.ok) throw new Error(r.detail || 'Falha no envio.')
      } else {
        r = await api('/audits', { method: 'POST', json: { source_type: kind, url: url.trim(), ref: ref.trim(), local_path: localPath.trim(), project_id: projectId || null, profile,
          agents: custom ? agents : null, scanners: custom ? tools : null, allow_network: network, authorized, project_name: name.trim() } })
      }
      navigate(`/live/${r.id}`)
    } catch (e: any) { setErr(e.message) } finally { setBusy(false) }
  }

  if (!profiles || !scanners || !settings) return <Loading />
  const toolInfo = (n: string) => scanners.find((s) => s.name === n)

  return (
    <div>
      <PageHeader eyebrow="03 / New Security Scan" title="Configurar auditoria" subtitle="Assistente em 7 etapas. Nenhum código é executado, nenhuma dependência é instalada e nenhum dado é enviado a terceiros sem autorização explícita." />
      {ws === 'demo' && <div className="mb-4"><Notice tone="ai">Você está no workspace de demonstração: esta auditoria ficará registrada no banco de demonstração.</Notice></div>}
      <ol className="mb-5 flex flex-wrap gap-2">
        {STEPS.map((s, i) => (
          <li key={s}><button onClick={() => (i <= step || sourceOk) && setStep(i)} className={cx('flex items-center gap-2 rounded-full border px-3 py-1.5 text-xs transition-colors',
            i === step ? 'border-cyber bg-cyber/10 text-cyber' : i < step ? 'border-line text-fg' : 'border-line text-dim')}>
            <span className={cx('mono flex h-5 w-5 items-center justify-center rounded-full text-[10px]', i < step ? 'bg-cyber text-ink-950' : 'bg-ink-700')}>{i < step ? <Check size={11} /> : i + 1}</span>{s}
          </button></li>
        ))}
      </ol>
      {err && <div className="mb-4"><ErrorBox error={err} /></div>}

      <div className="grid gap-4 lg:grid-cols-[1fr_340px]">
        <Panel eyebrow={`Etapa ${step + 1} de 7`} title={STEPS[step]}>
          {step === 0 && (
            <div className="space-y-4">
              <div className="grid grid-cols-2 gap-2 md:grid-cols-4">
                {([['repo', 'Repositório', <FolderGit2 size={18} />], ['zip', 'Arquivo ZIP', <FileArchive size={18} />], ['file', 'Arquivo individual', <FileCode2 size={18} />], ['local', 'Projeto local', <FolderOpen size={18} />]] as const).map(([k, l, ic]) => (
                  <button key={k} onClick={() => setKind(k)} className={cx('flex flex-col items-start gap-2 rounded-xl border p-3 text-left text-[13px]', kind === k ? 'border-cyber bg-cyber/5' : 'border-line hover:border-line-strong')}>
                    <span className={kind === k ? 'text-cyber' : 'text-muted'}>{ic}</span>{l}
                  </button>
                ))}
              </div>
              <Field label="Projeto (opcional)" hint="Vincula a auditoria ao histórico do projeto; decisões anteriores (falso positivo, risco aceito) são herdadas.">
                <select className="input" value={projectId} onChange={(e) => setProjectId(e.target.value)}>
                  <option value="">— criar/associar automaticamente —</option>
                  {(projects || []).map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
                </select>
              </Field>
              {kind === 'repo' && <Field label="URL do repositório" hint="GitHub, GitLab.com ou Bitbucket Cloud públicos. Repositório privado GitHub: configure CIS_GITHUB_TOKEN (somente leitura) no servidor; nunca informe tokens na URL.">
                <input className="input mono" placeholder="https://github.com/org/repositorio" value={url} onChange={(e) => setUrl(e.target.value)} /></Field>}
              {(kind === 'zip' || kind === 'file') && <Field label={kind === 'zip' ? `Arquivo ZIP (até ${diag?.limits?.max_archive_mb ?? 25} MiB)` : `Arquivo de código (até ${diag?.limits?.max_file_kb ?? 512} KiB)`}>
                <input className="input" type="file" accept={kind === 'zip' ? '.zip,application/zip' : undefined} onChange={(e) => setFile(e.target.files?.[0] || null)} /></Field>}
              {kind === 'local' && <>
                <Field label="Caminho do diretório" hint="Somente pastas dentro de CIS_LOCAL_ROOTS; links simbólicos não são seguidos."><input className="input mono" value={localPath} onChange={(e) => setLocalPath(e.target.value)} /></Field>
                {!diag?.local_roots_enabled && <Notice tone="warn">Projetos locais estão desativados neste servidor (CIS_LOCAL_ROOTS não definido). Use ZIP como alternativa.</Notice>}
              </>}
              {!projectId && <Field label="Nome do projeto (opcional)"><input className="input" value={name} onChange={(e) => setName(e.target.value)} maxLength={120} /></Field>}
            </div>
          )}
          {step === 1 && (kind === 'repo' ? (
            <div className="space-y-3">
              <Field label="Branch, tag ou commit" hint="Vazio = branch padrão. O commit efetivamente analisado é detectado a partir do snapshot e registrado na auditoria.">
                <div className="relative"><GitBranch size={14} className="absolute top-3 left-3 text-dim" /><input className="input mono !pl-9" placeholder="main, v2.1.0 ou SHA" value={ref} onChange={(e) => setRef(e.target.value)} /></div>
              </Field>
              <Notice>O CIS baixa um snapshot (arquivo) da referência informada. Histórico Git e submódulos externos não são analisados.</Notice>
            </div>
          ) : <Notice>Para {kind === 'local' ? 'projetos locais' : 'arquivos enviados'}, a versão analisada é o conteúdo exato recebido. Registre a versão no nome do projeto ou nas tags, se necessário.</Notice>)}
          {step === 2 && (
            <div className="space-y-3 text-[13px]">
              <p className="text-muted">Escopo aplicado pelo motor (limites configuráveis por variáveis de ambiente <span className="mono text-xs">CIS_*</span>):</p>
              <ul className="grid gap-2 md:grid-cols-2">
                {[['Arquivos por pacote', diag?.limits?.max_entries], ['Tamanho descompactado', `${diag?.limits?.max_unpacked_mb} MiB`], ['Tamanho por arquivo', `${diag?.limits?.max_file_kb} KiB`],
                  ['Tempo da auditoria', `${diag?.limits?.scan_timeout_s} s`], ['Tempo por scanner', `${settings.settings.limits.tool_timeout} s`], ['Memória do worker', diag?.limits?.worker_memory_mb ? `${diag.limits.worker_memory_mb} MiB` : 'sem limite']].map(([k, v]) => (
                  <li key={k as string} className="flex justify-between rounded-lg border border-line px-3 py-2"><span className="text-muted">{k}</span><span className="mono">{v as any}</span></li>))}
              </ul>
              <Notice>Excluídos automaticamente: <span className="mono text-xs">.git, node_modules, .venv, venv, dist, build, vendor, target, __pycache__</span>. Arquivos binários, acima do limite ou em formatos não suportados são listados na cobertura do relatório como não inspecionados.</Notice>
            </div>
          )}
          {step === 3 && (
            <div className="space-y-4">
              <div className="grid gap-2 md:grid-cols-3">
                {profiles.map((p) => (
                  <button key={p.id} onClick={() => setProfile(p.id)} className={cx('rounded-xl border p-3 text-left', profile === p.id ? 'border-cyber bg-cyber/5' : 'border-line hover:border-line-strong')}>
                    <div className="text-[13px] font-semibold">{p.name}</div><div className="mt-1 text-[11.5px] leading-snug text-muted">{p.description}</div>
                  </button>
                ))}
              </div>
              <div>
                <div className="mb-2 text-xs text-muted">Inspetores {custom ? '(selecione)' : 'do perfil'} — Orchestrator, Architecture Inspector, Evidence Validator, Remediation Advisor e Report Generator sempre participam.</div>
                <div className="grid gap-2 md:grid-cols-2">
                  {DETECTION.map((a) => (
                    <Toggle key={a} label={a} checked={agents.includes(a)} disabled={!custom} onChange={(v) => setAgents((s) => v ? [...s, a] : s.filter((x) => x !== a))} />
                  ))}
                </div>
              </div>
            </div>
          )}
          {step === 4 && (
            <div className="space-y-3">
              {['semgrep', 'bandit', 'gitleaks', 'checkov', 'osv-scanner', 'trivy', 'npm-audit', 'pip-audit'].map((n) => {
                const t = toolInfo(n)
                return (
                  <div key={n} className="flex items-center justify-between gap-3 rounded-xl border border-line p-3">
                    <Toggle label={<span className="mono">{n}</span>} hint={`${t?.kind} · ${t?.license}${t?.network ? ' · requer rede' : ''}`} checked={tools.includes(n)} disabled={!custom}
                      onChange={(v) => setTools((s) => v ? [...s, n] : s.filter((x) => x !== n))} />
                    <div className="text-right"><StatusDot status={t?.available ? 'completed' : 'unavailable'} label={t?.available ? `v${t.version}` : 'indisponível'} />
                      {!t?.available && t?.install && <div className="mono mt-1 text-[10px] text-dim">{t.install}</div>}</div>
                  </div>
                )
              })}
              <Toggle checked={network} onChange={setNetwork} disabled={!netAllowed} label={<span className="flex items-center gap-1.5"><Globe size={14} />Permitir consultas em rede nesta auditoria</span>}
                hint={netAllowed ? 'Envia somente nomes/versões de pacotes à API OSV e a ferramentas SCA; nunca código-fonte.' : 'Bloqueado: habilite "Permitir rede" em Settings › Privacidade.'} />
              <Notice tone="warn">Ferramentas indisponíveis são registradas como tal na cobertura — o CIS nunca simula resultados. Instale-as no servidor para ampliar a cobertura.</Notice>
            </div>
          )}
          {step === 5 && (
            <div className="space-y-3 text-[13px]">
              <Notice tone="ai" icon={<Sparkles size={15} />}>A detecção é 100% determinística (regras e scanners). A IA é opcional e atua somente após a auditoria, no Security Copilot, para explicar e priorizar — nunca como única fonte de um achado.</Notice>
              <div className="rounded-xl border border-line p-3">
                <div className="flex items-center justify-between"><span className="text-muted">Provedor configurado</span><span className="mono">{settings.settings.ai.provider || 'none'}</span></div>
                <div className="mt-2 flex items-center justify-between"><span className="text-muted">Envio de código à IA</span><span className={settings.settings.privacy.allow_ai_code_transfer ? 'text-high' : 'text-cyber'}>{settings.settings.privacy.allow_ai_code_transfer ? 'permitido (trechos mascarados)' : 'bloqueado'}</span></div>
              </div>
              <p className="flex items-center gap-1.5 text-xs text-dim"><Bot size={13} />Altere em Settings › Provedores de IA e Privacidade.</p>
            </div>
          )}
          {step === 6 && (
            <div className="space-y-3 text-[13px]">
              <ul className="space-y-1.5">
                <li><span className="text-muted">Origem:</span> <span className="mono">{kind === 'repo' ? url : kind === 'local' ? localPath : file?.name}</span></li>
                {kind === 'repo' && <li><span className="text-muted">Referência:</span> <span className="mono">{ref || 'padrão'}</span></li>}
                <li><span className="text-muted">Perfil:</span> {prof?.name}</li>
                <li><span className="text-muted">Inspetores:</span> {agents.length} + 5 de núcleo</li>
                <li><span className="text-muted">Scanners:</span> {tools.length ? tools.map((t) => `${t}${toolInfo(t)?.available ? '' : ' (indisponível)'}`).join(', ') : 'somente regras CIS'}</li>
                <li><span className="text-muted">Rede:</span> {network ? 'permitida (metadados de pacotes)' : 'não utilizada'}</li>
              </ul>
              {prof?.limitations?.map((l: string) => <Notice key={l} tone="warn">{l}</Notice>)}
              <label className="flex items-start gap-2.5 rounded-xl border border-line p-3">
                <input type="checkbox" className="mt-0.5 accent-[#00E5A0]" checked={authorized} onChange={(e) => setAuthorized(e.target.checked)} />
                <span>Confirmo que tenho autorização para analisar este código e que ele será tratado como conteúdo não confiável (somente leitura).</span>
              </label>
            </div>
          )}
          <div className="mt-6 flex justify-between">
            <Button icon={<ChevronLeft size={15} />} onClick={() => setStep((s) => Math.max(0, s - 1))} disabled={step === 0}>Voltar</Button>
            {step < 6 ? <Button variant="primary" onClick={() => setStep((s) => s + 1)} disabled={!canNext}>Avançar<ChevronRight size={15} /></Button>
              : <Button variant="primary" icon={<Rocket size={15} />} onClick={start} loading={busy} disabled={!authorized || !sourceOk}>Iniciar inspeção</Button>}
          </div>
        </Panel>

        <div className="space-y-4">
          <Panel eyebrow="Plano" title={prof?.name || 'Perfil'}>
            <p className="mb-3 text-[12.5px] text-muted">{prof?.description}</p>
            <div className="mono mb-1 text-[10px] tracking-widest text-dim uppercase">Verificações</div>
            <ul className="mb-3 space-y-1 text-[12px]">{agents.map((a) => <li key={a} className="flex items-center gap-1.5"><Check size={12} className="text-cyber" />{a}</li>)}</ul>
            <div className="mono mb-1 text-[10px] tracking-widest text-dim uppercase">Ferramentas</div>
            <ul className="space-y-1 text-[12px]">{tools.length === 0 && <li className="text-dim">somente regras determinísticas do CIS</li>}
              {tools.map((t) => <li key={t} className="flex items-center justify-between"><span className="mono">{t}</span><StatusDot status={toolInfo(t)?.available ? 'completed' : 'unavailable'} label={toolInfo(t)?.available ? 'ok' : 'indisponível'} /></li>)}</ul>
          </Panel>
          <Panel eyebrow="Garantias" title="Segurança do processamento">
            <ul className="space-y-2 text-[12px] text-muted">
              <li className="flex gap-2"><ShieldCheck size={14} className="shrink-0 text-cyber" />Worker isolado com limites de tempo{diag?.resource_limits ? ', memória e CPU' : ''}.</li>
              <li className="flex gap-2"><Lock size={14} className="shrink-0 text-cyber" />Credenciais mascaradas em achados, logs e relatórios.</li>
              <li className="flex gap-2"><FileArchive size={14} className="shrink-0 text-cyber" />Proteção contra Zip Slip, ZIP Bomb, links e caminhos reservados.</li>
              <li className="flex gap-2"><Globe size={14} className="shrink-0 text-cyber" />Allowlist de hosts por provedor e bloqueio de redirecionamentos (SSRF).</li>
            </ul>
          </Panel>
        </div>
      </div>
    </div>
  )
}
