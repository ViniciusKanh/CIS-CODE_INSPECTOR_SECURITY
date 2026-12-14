import { useEffect, useState } from 'react'
import { Database, Download, KeyRound, Palette, Plug, Scale, ShieldCheck, SlidersHorizontal, Stethoscope, Trash2 } from 'lucide-react'
import { api, download } from '../lib/api'
import { useApi } from '../lib/hooks'
import { Button, ErrorBox, Field, KV, Loading, Notice, PageHeader, Panel, SeverityBadge, StatusDot, Tabs, Toggle } from '../components/ui'
import { ModelSelect } from '../components/ModelSelect'

type Tab = 'ai' | 'scanners' | 'limits' | 'privacy' | 'ui' | 'data' | 'diag' | 'method'

export default function SettingsPage() {
  const { data, reload } = useApi<any>('/settings')
  const { data: diag } = useApi<any>('/system/diagnostics')
  const { data: rules } = useApi<any[]>('/rules')
  const [tab, setTab] = useState<Tab>('ai')
  const [s, setS] = useState<any>(null)
  const [msg, setMsg] = useState<{ ok?: string; err?: string }>({})
  const [key, setKey] = useState({ provider: 'openai', key: '' })
  const [confirm, setConfirm] = useState('')
  const { data: cloud, reload: reloadCloud } = useApi<any>('/system/cloud')
  const [cloudForm, setCloudForm] = useState({ database_url: '', auth_token: '', secret_key: '' })
  useEffect(() => { if (data) setS(JSON.parse(JSON.stringify(data.settings))) }, [data])
  if (!data || !s) return <Loading />

  const save = async (section: string) => {
    setMsg({})
    try { await api(`/settings/${section}`, { method: 'PUT', json: s[section] }); setMsg({ ok: 'Configuração salva.' }); reload(true) } catch (e: any) { setMsg({ err: e.message }) }
  }
  const upd = (section: string, k: string, v: any) => setS((x: any) => ({ ...x, [section]: { ...x[section], [k]: v } }))
  const test = async () => { setMsg({}); try { const r = await api('/ai/test', { method: 'POST' }); setMsg({ ok: `Conexão OK (${r.usage.provider}/${r.usage.model}): "${r.reply}"` }) } catch (e: any) { setMsg({ err: e.message }) } }
  const storeKey = async () => { setMsg({}); try { await api(`/ai/keys/${key.provider}`, { method: 'PUT', json: { key: key.key } }); setKey({ ...key, key: '' }); setMsg({ ok: 'Chave guardada cifrada no cofre.' }); reload(true) } catch (e: any) { setMsg({ err: e.message }) } }
  const purge = async () => { setMsg({}); try { const r = await api('/data/purge', { method: 'POST', json: { confirm } }); setConfirm(''); setMsg({ ok: `${r.deleted} auditoria(s) excluída(s).` }) } catch (e: any) { setMsg({ err: e.message }) } }
  const saveCloud = async () => { setMsg({}); try { const r = await api('/system/cloud', { method: 'PUT', json: { ...cloudForm, enabled: true, test: true } }); setCloudForm({ database_url: '', auth_token: '', secret_key: '' }); setMsg({ ok: r.note }); reloadCloud(true) } catch (e: any) { setMsg({ err: e.message }) } }
  const disconnectCloud = async () => { setMsg({}); try { const r = await api('/system/cloud', { method: 'DELETE' }); setMsg({ ok: r.note }); reloadCloud(true) } catch (e: any) { setMsg({ err: e.message }) } }

  return (
    <div>
      <PageHeader eyebrow="18 / Settings & Integrations" title="Configurações e integrações" subtitle="Provedores de IA, scanners, limites, privacidade, retenção, dados e diagnóstico do ambiente." />
      <div className="mb-4 overflow-auto"><Tabs value={tab} onChange={(t) => { setTab(t); setMsg({}) }} items={[
        { id: 'ai', label: <span className="flex items-center gap-1.5"><Plug size={13} />IA</span> }, { id: 'scanners', label: 'Scanners' }, { id: 'limits', label: <span className="flex items-center gap-1.5"><SlidersHorizontal size={13} />Limites</span> },
        { id: 'privacy', label: <span className="flex items-center gap-1.5"><ShieldCheck size={13} />Privacidade</span> }, { id: 'ui', label: <span className="flex items-center gap-1.5"><Palette size={13} />Visual</span> },
        { id: 'data', label: <span className="flex items-center gap-1.5"><Database size={13} />Dados</span> }, { id: 'diag', label: <span className="flex items-center gap-1.5"><Stethoscope size={13} />Diagnóstico</span> },
        { id: 'method', label: <span className="flex items-center gap-1.5"><Scale size={13} />Metodologia</span> }]} /></div>
      {msg.ok && <div className="mb-4"><Notice tone="ok">{msg.ok}</Notice></div>}
      {msg.err && <div className="mb-4"><ErrorBox error={msg.err} /></div>}

      {tab === 'ai' && <div className="grid gap-4 lg:grid-cols-2">
        <Panel eyebrow="Provedor" title="Provedor de IA padrão">
          <div className="space-y-3">
            <Field label="Provedor"><select className="input" value={s.ai.provider} onChange={(e) => upd('ai', 'provider', e.target.value)}><option value="none">Nenhum (somente determinístico)</option>
              {data.providers.map((p: any) => <option key={p.id} value={p.id}>{p.label}{p.remote ? ' — remoto' : ' — local'}</option>)}</select></Field>
            <Field label="Modelo" hint="Traz os modelos ativos da sua conta, agrupados por potência."><ModelSelect provider={s.ai.provider} value={s.ai.model} onChange={(v) => upd('ai', 'model', v)} /></Field>
            <Field label="URL do Ollama" hint="Restrita a localhost/127.0.0.1 (proteção SSRF)."><input className="input mono" value={s.ai.ollama_url} onChange={(e) => upd('ai', 'ollama_url', e.target.value)} /></Field>
            <div className="flex justify-end gap-2"><Button onClick={test}>Testar conexão</Button><Button variant="primary" onClick={() => save('ai')}>Salvar</Button></div>
          </div>
        </Panel>
        <Panel eyebrow="Chaves" title={<span className="flex items-center gap-2"><KeyRound size={15} />Gerenciamento seguro de chaves</span>}>
          <div className="space-y-2">{data.providers.map((p: any) => (
            <div key={p.id} className="flex items-center justify-between rounded-lg border border-line px-3 py-2 text-[12.5px]"><span>{p.label}<span className="mono ml-2 text-[10.5px] text-dim">{p.env || ''}</span></span>
              <StatusDot status={p.configured ? 'completed' : 'unavailable'} label={p.configured ? p.key_source : 'sem chave'} /></div>))}</div>
          <div className="mt-4 grid grid-cols-[130px_1fr_auto] gap-2">
            <select className="input" value={key.provider} onChange={(e) => setKey({ ...key, provider: e.target.value })}>{data.providers.filter((p: any) => p.env).map((p: any) => <option key={p.id} value={p.id}>{p.label}</option>)}</select>
            <input type="password" autoComplete="off" className="input mono" placeholder="cole a chave" value={key.key} onChange={(e) => setKey({ ...key, key: e.target.value })} />
            <Button onClick={storeKey} disabled={key.key.length < 8}>Armazenar</Button>
          </div>
          <p className="mt-2 text-[11px] text-dim">Chaves nunca são exibidas e são guardadas cifradas (cofre{data.providers[0]?.vault ? ' ativo' : ' indisponível'}) ou lidas de variáveis de ambiente. A configuração completa fica no Painel Admin.</p>
        </Panel>
      </div>}

      {tab === 'scanners' && <Panel eyebrow="Ferramentas" title="Scanners de segurança" pad={false}>
        <table className="tbl"><thead><tr><th>Ferramenta</th><th>Tipo</th><th>Status</th><th>Licença</th><th>Rede</th><th>Habilitado</th></tr></thead>
          <tbody>{data.scanners.map((t: any) => (
            <tr key={t.name}><td><div className="mono">{t.name}</div><div className="max-w-md text-[11px] text-dim">{t.description}</div></td><td className="text-[12px]">{t.kind}</td>
              <td><StatusDot status={!t.integrated ? 'skipped' : t.available ? 'completed' : 'unavailable'} label={!t.integrated ? 'não integrado' : t.available ? `v${t.version}` : 'não instalado'} /></td>
              <td className="text-[11.5px] text-muted">{t.license}{!t.available && t.integrated && t.install && <div className="mono mt-1 text-[10.5px] text-medium">{t.install}</div>}</td><td className="text-[12px]">{t.network ? 'sim' : 'não'}</td>
              <td>{t.integrated && <Toggle checked={!s.scanners.disabled.includes(t.name)} onChange={(v) => upd('scanners', 'disabled', v ? s.scanners.disabled.filter((x: string) => x !== t.name) : [...s.scanners.disabled, t.name])} label="" />}</td></tr>))}</tbody></table>
        <div className="flex items-center justify-between px-5 py-3"><span className="text-[11.5px] text-dim">Provisione com scripts/install_tools.py (pip + binários oficiais com SHA-256 fixado); a detecção de versão é automática.</span><Button variant="primary" onClick={() => save('scanners')}>Salvar</Button></div>
      </Panel>}

      {tab === 'limits' && <Panel eyebrow="Recursos" title="Limites de processamento e tokens">
        <div className="grid gap-3 md:grid-cols-2">
          {[['max_tokens_per_request', 'Tokens por requisição de IA'], ['max_tokens_per_day', 'Tokens por dia (24h)'], ['tool_timeout', 'Timeout por scanner (s)'], ['scan_timeout', 'Timeout informativo da auditoria (s)']].map(([k, l]) => (
            <Field key={k} label={l}><input type="number" min={1} className="input" value={s.limits[k]} onChange={(e) => upd('limits', k, Number(e.target.value))} /></Field>))}
        </div>
        <p className="mt-3 text-[11.5px] text-dim">Limites de ingestão (tamanho de ZIP, arquivos, memória do worker) são definidos por variáveis de ambiente CIS_* e exibidos em Diagnóstico.</p>
        <div className="mt-3 flex justify-end"><Button variant="primary" onClick={() => save('limits')}>Salvar</Button></div>
      </Panel>}

      {tab === 'privacy' && <Panel eyebrow="Privacidade" title="Proteção de dados e código">
        <div className="space-y-4">
          <Toggle checked={s.privacy.retain_source} onChange={(v) => upd('privacy', 'retain_source', v)} label="Reter snapshot do código para o explorador e trechos de evidência" hint="Desativado: nenhum código é armazenado após a auditoria (explorador, trechos e patches ficam indisponíveis)." />
          <Toggle checked={s.privacy.allow_network} onChange={(v) => upd('privacy', 'allow_network', v)} label="Permitir consultas em rede (OSV, npm audit, pip-audit, Trivy)" hint="Envia apenas nomes e versões de pacotes. Cada auditoria ainda exige opção explícita." />
          <Toggle checked={s.privacy.allow_ai_code_transfer} onChange={(v) => upd('privacy', 'allow_ai_code_transfer', v)} label="Permitir envio de trechos de código (mascarados) a provedores de IA" hint="Não envie código proprietário a provedores externos sem autorização formal." />
          <Field label="Retenção de auditorias (dias)" hint="0 = manter indefinidamente. Aplicado ao workspace real a cada hora."><input type="number" min={0} className="input !w-40" value={s.privacy.retention_days} onChange={(e) => upd('privacy', 'retention_days', Number(e.target.value))} /></Field>
          <div className="flex justify-end"><Button variant="primary" onClick={() => save('privacy')}>Salvar</Button></div>
        </div>
      </Panel>}

      {tab === 'ui' && <Panel eyebrow="Aparência" title="Preferências visuais">
        <div className="space-y-3">
          <Field label="Tema"><select className="input !w-60" value={s.ui.theme} onChange={(e) => upd('ui', 'theme', e.target.value)}><option value="dark">Escuro (SOC)</option></select></Field>
          <p className="text-[11.5px] text-dim">Tema claro planejado; o design system já utiliza tokens centralizados (index.css › @theme).</p>
          <div className="flex flex-wrap gap-2">{['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'].map((x) => <SeverityBadge key={x} sev={x} />)}</div>
          <div className="flex justify-end"><Button variant="primary" onClick={() => save('ui')}>Salvar</Button></div>
        </div>
      </Panel>}

      {tab === 'data' && <div className="grid gap-4 lg:grid-cols-2">
        <Panel eyebrow="Exportação" title="Exportar dados do workspace">
          <p className="mb-3 text-[12.5px] text-muted">Projetos, auditorias, achados (mascarados), correções e configurações em JSON.</p>
          <Button icon={<Download size={14} />} onClick={() => download('/data/export', 'cis-export.json').catch((e) => setMsg({ err: e.message }))}>Exportar JSON</Button>
        </Panel>
        <Panel eyebrow="Exclusão" title="Excluir auditorias">
          <p className="mb-3 text-[12.5px] text-muted">Remove todas as auditorias finalizadas do workspace ativo e seus snapshots. Ação irreversível; a exclusão no SQLite não garante apagamento físico do arquivo.</p>
          <div className="flex gap-2"><input className="input" placeholder='digite "EXCLUIR"' value={confirm} onChange={(e) => setConfirm(e.target.value)} /><Button variant="danger" icon={<Trash2 size={14} />} disabled={confirm !== 'EXCLUIR'} onClick={purge}>Excluir</Button></div>
        </Panel>
        <Panel eyebrow="Nuvem" title="Banco na nuvem (Turso)" className="lg:col-span-2">
          {cloud ? <>
            <p className="mb-3 text-[12.5px] text-muted">Conecte o EXE/local ao mesmo banco Turso da Vercel: conta, chave de IA (cofre) e histórico de auditorias passam a ser compartilhados — configure uma vez só. Os scanners continuam rodando localmente.</p>
            <KV items={[
              ['Banco ativo agora', <b className="mono">{cloud.active_backend}</b>],
              ['Configurado para nuvem', cloud.enabled ? 'sim' : 'não'],
              ['URL', cloud.database_url ? <span className="mono text-[11px] break-all">{cloud.database_url}</span> : '—'],
              ['Token do Turso', cloud.token_set ? 'definido' : '—'],
              ['CIS_SECRET_KEY', cloud.secret_set ? 'definida' : '—'],
              ['libSQL neste backend', cloud.libsql_available ? 'disponível' : 'indisponível (sem Turso aqui)'],
            ]} />
            {!cloud.libsql_available && <p className="mt-2 rounded-md border border-amber-500/30 bg-amber-500/5 px-3 py-2 text-[11.5px] text-muted">Este backend não embute a biblioteca do Turso (o EXE do Windows não a suporta). Aqui o CIS usa banco local. Para o banco compartilhado na nuvem, use a implantação em container (Linux), que roda o Turso e todos os scanners.</p>}
            <div className="mt-3 grid gap-2 sm:grid-cols-2">
              <input className="input sm:col-span-2" placeholder="libsql://seu-banco.turso.io" value={cloudForm.database_url} onChange={(e) => setCloudForm({ ...cloudForm, database_url: e.target.value })} />
              <input className="input" type="password" autoComplete="off" placeholder={cloud.token_set ? 'Turso auth token (manter atual: deixe vazio)' : 'Turso auth token'} value={cloudForm.auth_token} onChange={(e) => setCloudForm({ ...cloudForm, auth_token: e.target.value })} />
              <input className="input" type="password" autoComplete="off" placeholder={cloud.secret_set ? 'CIS_SECRET_KEY (manter atual: deixe vazio)' : 'CIS_SECRET_KEY (mesma da Vercel)'} value={cloudForm.secret_key} onChange={(e) => setCloudForm({ ...cloudForm, secret_key: e.target.value })} />
            </div>
            <div className="mt-3 flex flex-wrap gap-2">
              <Button variant="primary" icon={<Database size={14} />} disabled={!cloudForm.database_url || !cloud.libsql_available} onClick={saveCloud}>Salvar e testar conexão</Button>
              {cloud.enabled && <Button variant="subtle" onClick={disconnectCloud}>Desconectar</Button>}
            </div>
            <p className="mt-3 text-[11.5px] text-dim">Credenciais ficam num arquivo local protegido, lido antes de o banco abrir (por isso o EXE não esquece mais). Use a <b>mesma CIS_SECRET_KEY da Vercel</b> para compartilhar o cofre da chave de IA e as sessões. É preciso <b>reiniciar o CIS</b> após salvar.</p>
          </> : <p className="text-[12px] text-dim">Disponível apenas para administradores.</p>}
        </Panel>
      </div>}

      {tab === 'diag' && (diag ? <div className="grid gap-4 lg:grid-cols-2">
        <Panel eyebrow="Ambiente" title="Diagnóstico">
          <KV items={[['Versão', diag.version], ['Python', diag.python], ['Plataforma', diag.platform], ['Worker', diag.worker_mode], ['Limites de recurso (POSIX)', diag.resource_limits ? 'aplicados' : 'indisponíveis (Windows)'],
            ['Banco', `${diag.database.path_name} · ${diag.database.size_kb} KiB · esquema v${diag.database.schema_version}`], ['Disco livre', `${diag.disk_free_gb} GiB`],
            ['Fila', `${diag.queue?.queued ?? 0} aguardando · ${diag.queue?.running ?? 0} em execução · limite ${diag.queue?.max_pending}`],
            ['Workers', `${diag.queue?.embedded_worker ? 'embutido na API' : 'externos (python -m cis.worker)'} · ${diag.queue?.workers_per_process} slot(s)/processo`],
            ['Projetos locais', diag.local_roots_enabled ? 'habilitados' : 'desativados'], ['Proxy do sistema', diag.system_proxy ? 'usado' : 'ignorado'], ['Webhook', diag.webhook_enabled ? 'ativo' : 'desativado'], ['Frontend', diag.frontend_build ? 'build React' : 'legado']]} />
        </Panel>
        <Panel eyebrow="Limites" title="Ingestão e execução">
          <KV items={Object.entries(diag.limits).map(([k, v]) => [k, String(v)])} />
          <div className="mt-4 space-y-1">{diag.scanners.map((t: any) => <div key={t.name} className="flex justify-between text-[12px]"><span className="mono">{t.name}</span><StatusDot status={t.available ? 'completed' : 'unavailable'} label={t.available ? t.version : 'ausente'} /></div>)}</div>
        </Panel>
      </div> : <Loading />)}

      {tab === 'method' && <div className="grid gap-4 lg:grid-cols-[1fr_1.4fr]">
        <Panel eyebrow="Security Score" title="Metodologia do indicador">
          <div className="space-y-2 text-[12.5px] text-[#cbd5e1]">
            <p className="mono rounded-lg bg-ink-950 p-2 text-[11.5px]">score = 100 × e^(−Σ peso × fator / 60)</p>
            <p>Pesos por gravidade: Critical 25 · High 10 · Medium 4 · Low 1 · Informational 0.</p>
            <p>Fator de confiança: Alta 1,0 · Média 0,7 · Baixa 0,4. Falsos positivos e corrigidos são excluídos.</p>
            <p>Notas: A ≥ 90 · B ≥ 75 · C ≥ 60 · D ≥ 40 · E ≥ 20 · F &lt; 20. A cobertura de arquivos é reportada separadamente.</p>
            <Notice tone="warn">Indicador heurístico para priorização. Não é garantia de segurança: depende das regras e ferramentas executadas e não considera explorabilidade real.</Notice>
          </div>
        </Panel>
        <Panel eyebrow="Regras" title={`Catálogo de regras determinísticas (${rules?.length ?? 0})`} pad={false}>
          <div className="max-h-[520px] overflow-auto"><table className="tbl"><thead><tr><th>Regra</th><th>Título</th><th>Grav.</th><th>CWE</th><th>Agente</th></tr></thead>
            <tbody>{(rules || []).map((r) => <tr key={r.id}><td className="mono text-[11px]">{r.id}</td><td className="text-[12px]">{r.title}</td><td><SeverityBadge sev={r.severity} compact /></td><td className="mono text-[11px]">{r.cwe}</td><td className="text-[11px] text-muted">{r.agent.replace(' Inspector', '')}</td></tr>)}</tbody></table></div>
        </Panel>
      </div>}
    </div>
  )
}
