import { useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { Archive, FolderGit2, GitBranch, Pencil, Play, Plus, Trash2 } from 'lucide-react'
import { api } from '../lib/api'
import { useApi } from '../lib/hooks'
import { ago, fmtDate, scoreColor, shortId, SOURCE_LABEL } from '../lib/format'
import { Button, Empty, ErrorBox, Field, KV, Loading, Modal, Notice, PageHeader, Panel, SeverityBar, StatusDot } from '../components/ui'

const EMPTY = { name: '', description: '', source_type: 'repo', source_url: '', default_ref: '', owner: 'local', tags: '' }

function ProjectForm({ initial, onSaved, onClose, editId }: { initial: any; onSaved: () => void; onClose: () => void; editId?: string }) {
  const [form, setForm] = useState({ ...EMPTY, ...initial, tags: (initial.tags || []).join?.(', ') ?? initial.tags ?? '' })
  const [err, setErr] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const set = (k: string, v: string) => setForm((f: any) => ({ ...f, [k]: v }))
  const save = async () => {
    setBusy(true); setErr(null)
    const body: any = { ...form, tags: form.tags.split(',').map((t: string) => t.trim()).filter(Boolean) }
    try {
      if (editId) { delete body.source_type; await api(`/projects/${editId}`, { method: 'PATCH', json: body }) }
      else await api('/projects', { method: 'POST', json: body })
      onSaved(); onClose()
    } catch (e: any) { setErr(e.message) } finally { setBusy(false) }
  }
  return (
    <div className="space-y-3">
      {err && <ErrorBox error={err} />}
      <Field label="Nome"><input className="input" value={form.name} onChange={(e) => set('name', e.target.value)} maxLength={120} /></Field>
      <Field label="Descrição"><textarea className="input min-h-[70px]" value={form.description} onChange={(e) => set('description', e.target.value)} /></Field>
      {!editId && (
        <Field label="Tipo de origem">
          <select className="input" value={form.source_type} onChange={(e) => set('source_type', e.target.value)}>
            <option value="repo">Repositório remoto (GitHub/GitLab/Bitbucket)</option><option value="zip">Arquivo ZIP</option><option value="file">Arquivo individual</option><option value="local">Projeto local</option>
          </select>
        </Field>
      )}
      {form.source_type === 'repo' && <>
        <Field label="URL do repositório" hint="Raiz pública, sem token ou parâmetros. Repositórios privados GitHub exigem CIS_GITHUB_TOKEN (somente leitura) no backend.">
          <input className="input mono" placeholder="https://github.com/org/repo" value={form.source_url} onChange={(e) => set('source_url', e.target.value)} /></Field>
        <Field label="Branch / tag / commit padrão"><input className="input mono" placeholder="padrão do repositório" value={form.default_ref} onChange={(e) => set('default_ref', e.target.value)} /></Field>
      </>}
      {form.source_type === 'local' && <Field label="Caminho local" hint="Precisa estar dentro de CIS_LOCAL_ROOTS."><input className="input mono" value={form.source_url} onChange={(e) => set('source_url', e.target.value)} /></Field>}
      <div className="grid grid-cols-2 gap-3">
        <Field label="Proprietário"><input className="input" value={form.owner} onChange={(e) => set('owner', e.target.value)} /></Field>
        <Field label="Tags (vírgula)"><input className="input" value={form.tags} onChange={(e) => set('tags', e.target.value)} /></Field>
      </div>
      <div className="flex justify-end gap-2 pt-2"><Button onClick={onClose}>Cancelar</Button><Button variant="primary" onClick={save} loading={busy} disabled={!form.name.trim()}>Salvar</Button></div>
    </div>
  )
}

export default function Projects() {
  const { data, error, loading, reload } = useApi<any[]>('/projects')
  const [open, setOpen] = useState(false)
  const [q, setQ] = useState('')
  const list = (data || []).filter((p) => !q || (p.name + p.source_url + p.tags.join(' ')).toLowerCase().includes(q.toLowerCase()))
  return (
    <div>
      <PageHeader eyebrow="02 / Project Registry" title="Projetos auditados" subtitle="Cadastro, origem, versão analisada, tecnologias detectadas e status de segurança de cada projeto."
        actions={<Button variant="primary" icon={<Plus size={15} />} onClick={() => setOpen(true)}>Novo projeto</Button>} />
      <div className="mb-4"><input className="input max-w-sm" placeholder="Filtrar por nome, URL ou tag…" value={q} onChange={(e) => setQ(e.target.value)} /></div>
      {error && <ErrorBox error={error} onRetry={reload} />}
      {loading && !data ? <Loading /> : list.length === 0 ? (
        <div className="panel"><Empty title="Nenhum projeto cadastrado" icon={<FolderGit2 size={22} />}>Projetos também são criados automaticamente ao iniciar uma auditoria.</Empty></div>
      ) : (
        <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
          {list.map((p) => (
            <Link to={`/projects/${p.id}`} key={p.id} className="panel panel-hover block p-4">
              <div className="flex items-start justify-between gap-3">
                <div className="min-w-0">
                  <div className="truncate font-display text-[15px] font-semibold">{p.name}</div>
                  <div className="mono mt-0.5 truncate text-[11px] text-dim">{p.source_url || SOURCE_LABEL[p.source_type]}</div>
                </div>
                <div className="text-right">
                  <div className="font-display text-2xl font-bold" style={{ color: scoreColor(p.last_audit?.score) }}>{p.last_audit?.score ?? '—'}</div>
                  <div className="mono text-[9px] text-dim uppercase">indicador</div>
                </div>
              </div>
              <div className="mt-3"><SeverityBar counts={p.last_audit?.counts} /></div>
              <div className="mt-3 flex flex-wrap gap-1.5">
                <span className="rounded-md bg-ink-700 px-1.5 py-0.5 text-[10.5px] text-muted">{SOURCE_LABEL[p.source_type]}</span>
                {Object.keys(p.last_audit?.languages || {}).slice(0, 3).map((l) => <span key={l} className="rounded-md bg-tech/10 px-1.5 py-0.5 text-[10.5px] text-tech">{l}</span>)}
                {(p.last_audit?.frameworks || []).slice(0, 2).map((l: string) => <span key={l} className="rounded-md bg-ai/10 px-1.5 py-0.5 text-[10.5px] text-ai">{l}</span>)}
                {p.tags.map((t: string) => <span key={t} className="rounded-md border border-line px-1.5 py-0.5 text-[10.5px] text-dim">#{t}</span>)}
              </div>
              <div className="mono mt-3 flex items-center justify-between text-[10.5px] text-dim">
                <span>{p.audit_count} auditoria(s)</span><span>{p.last_audit ? `${ago(p.last_audit.created)}` : 'nunca auditado'}</span>
              </div>
            </Link>
          ))}
        </div>
      )}
      <Modal open={open} onClose={() => setOpen(false)} title="Novo projeto"><ProjectForm initial={{}} onSaved={reload} onClose={() => setOpen(false)} /></Modal>
    </div>
  )
}

export function ProjectDetail() {
  const { id } = useParams()
  const navigate = useNavigate()
  const { data: p, error, loading, reload } = useApi<any>(`/projects/${id}`, [id], 8000)
  const [edit, setEdit] = useState(false)
  const [busy, setBusy] = useState(false)
  const [msg, setMsg] = useState<string | null>(null)
  if (loading && !p) return <Loading />
  if (error) return <ErrorBox error={error} />
  if (!p) return null
  const rescan = async () => {
    setBusy(true); setMsg(null)
    try { const r = await api(`/projects/${id}/scan?profile=standard`, { method: 'POST' }); navigate(`/live/${r.id}`) } catch (e: any) { setMsg(e.message) } finally { setBusy(false) }
  }
  const remove = async () => {
    if (!confirm(`Excluir o projeto "${p.name}" e todas as suas auditorias? Esta ação não pode ser desfeita.`)) return
    try { await api(`/projects/${id}`, { method: 'DELETE' }); navigate('/projects') } catch (e: any) { setMsg(e.message) }
  }
  const archive = async () => { await api(`/projects/${id}`, { method: 'PATCH', json: { archived: p.archived ? 0 : 1 } }); reload() }
  const last = p.last_audit
  return (
    <div>
      <PageHeader eyebrow="Project Registry / Detalhe" title={p.name} subtitle={p.description || 'Sem descrição.'}
        actions={<>
          <Button icon={<Pencil size={14} />} onClick={() => setEdit(true)}>Editar</Button>
          <Button icon={<Archive size={14} />} onClick={archive}>{p.archived ? 'Restaurar' : 'Arquivar'}</Button>
          <Button variant="danger" icon={<Trash2 size={14} />} onClick={remove}>Excluir</Button>
          {p.source_type === 'repo' ? <Button variant="primary" icon={<Play size={14} />} onClick={rescan} loading={busy}>Reauditar</Button>
            : <Button variant="primary" icon={<Play size={14} />} onClick={() => navigate(`/scan/new?project=${p.id}`)}>Nova auditoria</Button>}
        </>} />
      {msg && <div className="mb-4"><ErrorBox error={msg} /></div>}
      <div className="grid gap-4 lg:grid-cols-3">
        <Panel eyebrow="Identificação" title="Origem e versão">
          <KV items={[
            ['Origem', SOURCE_LABEL[p.source_type]], ['Repositório', <span className="mono text-xs">{p.source_url || '—'}</span>],
            ['Branch padrão', <span className="mono text-xs"><GitBranch size={12} className="mr-1 inline" />{p.default_ref || 'padrão'}</span>],
            ['Último commit', <span className="mono text-xs">{last?.commit || 'não identificado'}</span>], ['Proprietário', p.owner],
            ['Criado', fmtDate(p.created)], ['Tags', p.tags.join(', ') || '—'],
          ]} />
        </Panel>
        <Panel eyebrow="Tecnologias" title="Inventário detectado">
          <KV items={[
            ['Linguagens', Object.entries(last?.languages || {}).map(([k, v]) => `${k} (${v})`).join(', ') || '—'],
            ['Frameworks', (last?.frameworks || []).join(', ') || '—'], ['Dependências', last?.dependency_count ?? '—'],
          ]} />
          <p className="mt-3 text-[11.5px] text-dim">Extraído da auditoria mais recente; nenhuma dependência foi instalada.</p>
        </Panel>
        <Panel eyebrow="Status" title="Segurança">
          {last ? <>
            <div className="flex items-baseline gap-2"><span className="font-display text-4xl font-bold" style={{ color: scoreColor(last.score) }}>{last.score ?? '—'}</span><span className="text-xs text-muted">indicador heurístico</span></div>
            <div className="my-3"><SeverityBar counts={last.counts} /></div>
            <div className="flex gap-2"><Link className="text-xs text-tech hover:underline" to={`/vulnerabilities?project_id=${p.id}`}>vulnerabilidades</Link><Link className="text-xs text-tech hover:underline" to={`/reports?audit=${last.id}`}>relatórios</Link></div>
          </> : <Empty title="Nunca auditado" />}
        </Panel>
      </div>
      <Panel className="mt-4" eyebrow="Histórico" title="Auditorias do projeto" pad={false}>
        {p.audits.length === 0 ? <Empty title="Sem auditorias" /> : (
          <div className="overflow-auto"><table className="tbl">
            <thead><tr><th>Data</th><th>Ref</th><th>Commit</th><th>Perfil</th><th>Gatilho</th><th>Status</th><th>Indicador</th><th>Gravidade</th></tr></thead>
            <tbody>{p.audits.map((a: any) => (
              <tr key={a.id} className="row" onClick={() => navigate(`/live/${a.id}`)}>
                <td>{fmtDate(a.created)}</td><td className="mono text-xs">{a.ref || 'padrão'}</td><td className="mono text-xs">{shortId(a.commit_sha)}</td><td>{a.profile}</td><td>{a.trigger}</td>
                <td><StatusDot status={a.status} /></td><td className="font-display font-bold" style={{ color: scoreColor(a.summary?.score) }}>{a.summary?.score ?? '—'}</td><td className="w-40"><SeverityBar counts={a.summary?.counts} /></td>
              </tr>))}</tbody>
          </table></div>
        )}
      </Panel>
      {p.schedules?.length > 0 && <div className="mt-4"><Notice>{p.schedules.length} agendamento(s) ativo(s) — veja em <Link className="underline" to="/automation">Security Automation</Link>.</Notice></div>}
      <Modal open={edit} onClose={() => setEdit(false)} title="Editar projeto"><ProjectForm initial={p} editId={p.id} onSaved={reload} onClose={() => setEdit(false)} /></Modal>
    </div>
  )
}
