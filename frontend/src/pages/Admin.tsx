import { useEffect, useState } from 'react'
import {
  Building2, Database, KeyRound, Plus, RefreshCw, ShieldAlert, Trash2, Users, Check, X,
} from 'lucide-react'
import { admin, api, type User } from '../lib/api'
import { useAuth } from '../lib/auth'
import { Button, Empty, ErrorBox, Field, Loading, Notice, PageHeader, Panel, Tabs, Toggle } from '../components/ui'
import { ModelSelect } from '../components/ModelSelect'

type TabId = 'users' | 'ai' | 'turso' | 'brand'

export default function Admin() {
  const { user } = useAuth()
  const [tab, setTab] = useState<TabId>('users')
  if (user?.role !== 'admin') {
    return (
      <>
        <PageHeader eyebrow="Administração" title="Painel Admin" />
        <Notice tone="warn" icon={<ShieldAlert size={15} />}>Acesso restrito a administradores.</Notice>
      </>
    )
  }
  return (
    <>
      <PageHeader eyebrow="Administração" title="Painel Admin"
        subtitle="Gerencie contas, integrações de IA, banco Turso e identidade da plataforma. Segredos são guardados cifrados." />
      <Tabs value={tab} onChange={setTab} items={[
        { id: 'users', label: <span className="inline-flex items-center gap-1.5"><Users size={14} />Usuários</span> },
        { id: 'ai', label: <span className="inline-flex items-center gap-1.5"><KeyRound size={14} />Integrações de IA</span> },
        { id: 'turso', label: <span className="inline-flex items-center gap-1.5"><Database size={14} />Turso</span> },
        { id: 'brand', label: <span className="inline-flex items-center gap-1.5"><Building2 size={14} />Marca</span> },
      ]} />
      <div className="mt-5">
        {tab === 'users' && <UsersTab me={user} />}
        {tab === 'ai' && <AiTab />}
        {tab === 'turso' && <TursoTab />}
        {tab === 'brand' && <BrandTab />}
      </div>
    </>
  )
}

// ----------------------------------------------------------------- Usuários

function UsersTab({ me }: { me: User }) {
  const [rows, setRows] = useState<User[] | null>(null)
  const [error, setError] = useState('')
  const [form, setForm] = useState({ email: '', password: '', name: '', role: 'user' })
  const [busy, setBusy] = useState(false)
  const load = () => admin.listUsers().then(setRows).catch((e) => setError(e.message))
  useEffect(() => { load() }, [])

  const create = async (e: React.FormEvent) => {
    e.preventDefault(); setBusy(true); setError('')
    try {
      await admin.createUser(form)
      setForm({ email: '', password: '', name: '', role: 'user' })
      await load()
    } catch (err: any) { setError(err.message) } finally { setBusy(false) }
  }
  const toggleRole = async (u: User) => { await admin.patchUser(u.id, { role: u.role === 'admin' ? 'user' : 'admin' }).catch((e) => setError(e.message)); load() }
  const remove = async (u: User) => { if (confirm(`Remover ${u.email}?`)) { await admin.deleteUser(u.id).catch((e) => setError(e.message)); load() } }

  if (!rows) return <Loading />
  return (
    <div className="grid gap-5 lg:grid-cols-[1.4fr_1fr]">
      <Panel eyebrow="Contas" title="Usuários da plataforma" pad={false}
        actions={<Button size="sm" icon={<RefreshCw size={13} />} onClick={load}>Atualizar</Button>}>
        {error && <div className="p-3"><ErrorBox error={error} /></div>}
        <table className="tbl w-full">
          <thead><tr><th>Usuário</th><th>Papel</th><th>Último acesso</th><th></th></tr></thead>
          <tbody>
            {rows.map((u) => (
              <tr key={u.id} className="border-b border-line/60">
                <td className="px-3 py-2.5">
                  <div className="font-medium">{u.name || '—'}</div>
                  <div className="mono text-[11px] text-muted">{u.email}</div>
                </td>
                <td className="px-3">
                  <button onClick={() => toggleRole(u)} disabled={u.id === me.id}
                    className={u.role === 'admin' ? 'rounded-md bg-cyber/15 px-2 py-0.5 text-[11px] font-medium text-cyber' : 'rounded-md bg-ink-700 px-2 py-0.5 text-[11px] text-muted'}>
                    {u.role === 'admin' ? 'Administrador' : 'Usuário'}
                  </button>
                </td>
                <td className="mono px-3 text-[11px] text-muted">{u.last_login ? new Date(u.last_login).toLocaleString('pt-BR') : 'nunca'}</td>
                <td className="px-3 text-right">
                  {u.id !== me.id && <button onClick={() => remove(u)} className="text-dim hover:text-crit" aria-label="Remover"><Trash2 size={15} /></button>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </Panel>

      <Panel eyebrow="Novo" title="Criar usuário">
        <form onSubmit={create} className="space-y-3">
          <Field label="Nome"><input className="input" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} /></Field>
          <Field label="E-mail"><input className="input" type="email" required value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} /></Field>
          <Field label="Senha provisória" hint="Mínimo 8 caracteres; o usuário deverá trocá-la."><input className="input" type="text" required minLength={8} value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} /></Field>
          <Field label="Papel">
            <select className="input" value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value })}>
              <option value="user">Usuário</option><option value="admin">Administrador</option>
            </select>
          </Field>
          <Button type="submit" variant="primary" loading={busy} icon={<Plus size={15} />} className="w-full justify-center">Criar conta</Button>
        </form>
      </Panel>
    </div>
  )
}

// ----------------------------------------------------------------- Integrações de IA

function AiTab() {
  const [cfg, setCfg] = useState<any>(null)
  const [error, setError] = useState('')
  const [keys, setKeys] = useState<Record<string, string>>({})
  const [msg, setMsg] = useState('')
  const [ai, setAi] = useState<any>(null)
  const load = () => {
    admin.getConfig().then(setCfg).catch((e) => setError(e.message))
    api('/settings').then((d: any) => setAi(d.settings.ai)).catch(() => {})
  }
  useEffect(() => { load() }, [])
  if (!cfg) return error ? <ErrorBox error={error} /> : <Loading />

  const save = async (id: string) => {
    const key = (keys[id] || '').trim(); if (!key) return
    try { const r = await admin.setAiKey(id, key); setMsg(`Chave de ${id} guardada (${r.location}).`); setKeys({ ...keys, [id]: '' }); load() }
    catch (e: any) { setError(e.message) }
  }
  const clear = async (id: string) => { await admin.deleteAiKey(id).catch((e) => setError(e.message)); load() }
  const saveDefault = async () => {
    try { await api('/settings/ai', { method: 'PUT', json: ai }); setMsg('Provedor e modelo padrão salvos.') }
    catch (e: any) { setError(e.message) }
  }

  return (
    <div className="space-y-4">
      {!cfg.vault?.available && <Notice tone="warn" icon={<ShieldAlert size={15} />}>Cofre indisponível — defina <code>CIS_SECRET_KEY</code> ou instale <code>cryptography</code> para guardar chaves cifradas.</Notice>}
      {cfg.vault?.available && <Notice tone="ok" icon={<Check size={15} />}>Cofre ativo ({cfg.vault.source}). As chaves são guardadas cifradas no banco e não aparecem em texto puro.</Notice>}
      {msg && <Notice tone="ok">{msg}</Notice>}
      {error && <ErrorBox error={error} />}

      {ai && (
        <Panel eyebrow="Padrão" title="Provedor e modelo padrão">
          <div className="grid gap-4 md:grid-cols-2">
            <Field label="Provedor padrão">
              <select className="input" value={ai.provider} onChange={(e) => setAi({ ...ai, provider: e.target.value, model: '' })}>
                <option value="none">Nenhum (somente determinístico)</option>
                {cfg.providers.map((p: any) => <option key={p.id} value={p.id}>{p.label}{p.remote ? ' — remoto' : ' — local'}</option>)}
              </select>
            </Field>
            <Field label="Modelo" hint="Modelos ativos da sua conta, agrupados por potência.">
              <ModelSelect provider={ai.provider} value={ai.model} onChange={(v) => setAi({ ...ai, model: v })} />
            </Field>
          </div>
          <div className="mt-3 flex justify-end"><Button variant="primary" onClick={saveDefault}>Salvar padrão</Button></div>
        </Panel>
      )}

      <div className="grid gap-4 md:grid-cols-2">
        {cfg.providers.filter((p: any) => p.env).map((p: any) => (
          <Panel key={p.id} eyebrow={p.remote ? 'Provedor remoto' : 'Provedor local'} title={p.label}>
            <div className="mb-3 flex items-center gap-2 text-[12px]">
              {p.configured
                ? <span className="inline-flex items-center gap-1 text-cyber"><Check size={14} />Configurado · {p.key_source}</span>
                : <span className="inline-flex items-center gap-1 text-muted"><X size={14} />Sem chave</span>}
            </div>
            <div className="flex gap-2">
              <input className="input" type="password" placeholder={`Chave da API (${p.env})`} value={keys[p.id] || ''} onChange={(e) => setKeys({ ...keys, [p.id]: e.target.value })} />
              <Button variant="primary" onClick={() => save(p.id)}>Salvar</Button>
            </div>
            {p.configured && <button onClick={() => clear(p.id)} className="mt-2 text-[11.5px] text-dim hover:text-crit">Remover chave</button>}
          </Panel>
        ))}
      </div>
    </div>
  )
}

// ----------------------------------------------------------------- Turso

function TursoTab() {
  const [cfg, setCfg] = useState<any>(null)
  const [error, setError] = useState('')
  const [msg, setMsg] = useState('')
  const [form, setForm] = useState({ enabled: false, database_url: '', auth_token: '', sync: false })
  const [busy, setBusy] = useState(false)
  useEffect(() => { admin.getConfig().then((c) => { setCfg(c); setForm((f) => ({ ...f, enabled: c.config.turso.enabled, database_url: c.config.turso.database_url, sync: c.config.turso.sync })) }).catch((e) => setError(e.message)) }, [])
  if (!cfg) return error ? <ErrorBox error={error} /> : <Loading />

  const save = async (e: React.FormEvent) => {
    e.preventDefault(); setBusy(true); setError(''); setMsg('')
    try { const r = await admin.setTurso(form); setMsg(r.note); setForm({ ...form, auth_token: '' }) }
    catch (err: any) { setError(err.message) } finally { setBusy(false) }
  }
  return (
    <Panel eyebrow="Banco de dados" title="Turso (libSQL)" className="max-w-2xl">
      <Notice tone="info">O CIS opera hoje em SQLite local. As credenciais do Turso são guardadas cifradas; a migração dos dados para o Turso será habilitada em etapa posterior, concentrada na camada de armazenamento.</Notice>
      <form onSubmit={save} className="mt-4 space-y-3">
        <Toggle checked={form.enabled} onChange={(v) => setForm({ ...form, enabled: v })} label="Habilitar Turso" hint="Marca a intenção de uso; não altera o banco ativo ainda." />
        <Field label="Database URL"><input className="input" placeholder="libsql://seu-banco.turso.io" value={form.database_url} onChange={(e) => setForm({ ...form, database_url: e.target.value })} /></Field>
        <Field label="Auth token" hint={cfg.turso_token_set ? 'Um token já está guardado. Preencha para substituí-lo.' : 'Guardado cifrado no cofre.'}>
          <input className="input" type="password" placeholder={cfg.turso_token_set ? '•••••••• (configurado)' : 'eyJ...'} value={form.auth_token} onChange={(e) => setForm({ ...form, auth_token: e.target.value })} />
        </Field>
        <Toggle checked={form.sync} onChange={(v) => setForm({ ...form, sync: v })} label="Sincronização embarcada (embedded replica)" />
        {msg && <Notice tone="ok">{msg}</Notice>}
        {error && <ErrorBox error={error} />}
        <Button type="submit" variant="primary" loading={busy}>Guardar configuração</Button>
      </form>
    </Panel>
  )
}

// ----------------------------------------------------------------- Marca

function BrandTab() {
  const [cfg, setCfg] = useState<any>(null)
  const [error, setError] = useState('')
  const [msg, setMsg] = useState('')
  const [form, setForm] = useState({ product_name: '', org: '' })
  const [busy, setBusy] = useState(false)
  useEffect(() => { admin.getConfig().then((c) => { setCfg(c); setForm(c.config.branding) }).catch((e) => setError(e.message)) }, [])
  if (!cfg) return error ? <ErrorBox error={error} /> : <Loading />
  const save = async (e: React.FormEvent) => {
    e.preventDefault(); setBusy(true); setError(''); setMsg('')
    try { await admin.setConfig('branding', form); setMsg('Identidade atualizada.') }
    catch (err: any) { setError(err.message) } finally { setBusy(false) }
  }
  return (
    <Panel eyebrow="Identidade" title="Marca e organização" className="max-w-2xl">
      <form onSubmit={save} className="space-y-3">
        <Field label="Nome do produto"><input className="input" value={form.product_name} onChange={(e) => setForm({ ...form, product_name: e.target.value })} /></Field>
        <Field label="Organização"><input className="input" value={form.org} onChange={(e) => setForm({ ...form, org: e.target.value })} placeholder="Opcional" /></Field>
        {msg && <Notice tone="ok">{msg}</Notice>}
        {error && <ErrorBox error={error} />}
        <Button type="submit" variant="primary" loading={busy}>Salvar</Button>
      </form>
    </Panel>
  )
}

export function emptyHint() { return <Empty title="Nada aqui" /> }
