import { useState } from 'react'
import { KeyRound, Save, UserCog } from 'lucide-react'
import { auth } from '../lib/api'
import { useAuth } from '../lib/auth'
import { Button, Field, Notice, PageHeader, Panel } from '../components/ui'
import { Avatar } from '../components/Layout'

export default function Profile() {
  const { user, setUser } = useAuth()
  const [name, setName] = useState(user?.name || '')
  const [savingName, setSavingName] = useState(false)
  const [profileMsg, setProfileMsg] = useState('')
  const [pwd, setPwd] = useState({ current: '', next: '', confirm: '' })
  const [savingPwd, setSavingPwd] = useState(false)
  const [pwdMsg, setPwdMsg] = useState('')
  const [pwdErr, setPwdErr] = useState('')

  const saveProfile = async (e: React.FormEvent) => {
    e.preventDefault(); setSavingName(true); setProfileMsg('')
    try { const u = await auth.updateProfile({ name: name.trim() }); setUser(u); setProfileMsg('Perfil atualizado.') }
    finally { setSavingName(false) }
  }
  const savePwd = async (e: React.FormEvent) => {
    e.preventDefault(); setPwdErr(''); setPwdMsg('')
    if (pwd.next !== pwd.confirm) { setPwdErr('A confirmação não confere.'); return }
    setSavingPwd(true)
    try { await auth.changePassword(pwd.current, pwd.next); setPwdMsg('Senha alterada.'); setPwd({ current: '', next: '', confirm: '' }) }
    catch (err: any) { setPwdErr(err.message) } finally { setSavingPwd(false) }
  }

  return (
    <>
      <PageHeader eyebrow="Conta" title="Meu perfil" subtitle="Atualize seus dados e a senha de acesso." />
      <div className="grid gap-5 lg:grid-cols-2">
        <Panel eyebrow="Dados" title="Informações da conta">
          <div className="mb-4 flex items-center gap-3">
            <Avatar user={user!} size={52} />
            <div>
              <div className="font-display text-lg font-bold">{user?.name || user?.email}</div>
              <div className="mono text-[11px] text-muted">{user?.email}</div>
              <span className={user?.role === 'admin' ? 'mt-1 inline-block rounded bg-cyber/15 px-1.5 py-0.5 text-[10px] font-medium text-cyber' : 'mt-1 inline-block rounded bg-ink-700 px-1.5 py-0.5 text-[10px] text-muted'}>
                {user?.role === 'admin' ? 'Administrador' : 'Usuário'}
              </span>
            </div>
          </div>
          <form onSubmit={saveProfile} className="space-y-3">
            <Field label="Nome"><input className="input" value={name} onChange={(e) => setName(e.target.value)} /></Field>
            {profileMsg && <Notice tone="ok">{profileMsg}</Notice>}
            <Button type="submit" variant="primary" loading={savingName} icon={<Save size={15} />}>Salvar</Button>
          </form>
        </Panel>

        <Panel eyebrow="Segurança" title="Alterar senha" actions={<KeyRound size={16} className="text-muted" />}>
          <form onSubmit={savePwd} className="space-y-3">
            <Field label="Senha atual"><input className="input" type="password" required value={pwd.current} onChange={(e) => setPwd({ ...pwd, current: e.target.value })} /></Field>
            <Field label="Nova senha" hint="Mínimo 8 caracteres."><input className="input" type="password" required minLength={8} value={pwd.next} onChange={(e) => setPwd({ ...pwd, next: e.target.value })} /></Field>
            <Field label="Confirmar nova senha"><input className="input" type="password" required value={pwd.confirm} onChange={(e) => setPwd({ ...pwd, confirm: e.target.value })} /></Field>
            {pwdMsg && <Notice tone="ok">{pwdMsg}</Notice>}
            {pwdErr && <Notice tone="warn" icon={<UserCog size={15} />}>{pwdErr}</Notice>}
            <Button type="submit" variant="primary" loading={savingPwd} icon={<KeyRound size={15} />}>Trocar senha</Button>
          </form>
        </Panel>
      </div>
    </>
  )
}
