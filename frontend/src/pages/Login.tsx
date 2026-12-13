import { useState } from 'react'
import { AlertTriangle, ArrowRight, Boxes, KeyRound, LockKeyhole, Mail, ShieldCheck, Sparkles, Workflow } from 'lucide-react'
import { auth } from '../lib/api'
import { useAuth } from '../lib/auth'
import { LogoMark } from '../components/Layout'
import { Button } from '../components/ui'

const HIGHLIGHTS = [
  { icon: <ShieldCheck size={16} />, title: 'Auditoria defensiva', text: 'Análise estática, segredos, dependências e configuração.' },
  { icon: <Workflow size={16} />, title: 'Modelagem de ameaças', text: 'Caminhos de ataque e exposição, baseados em evidências.' },
  { icon: <Sparkles size={16} />, title: 'IA com travas', text: 'Narrativa e triagem assistidas, sem gerar exploits.' },
]

export default function Login() {
  const { boot, setUser } = useAuth()
  const [mode, setMode] = useState<'login' | 'register'>('login')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [name, setName] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const allowRegister = boot?.allow_register ?? false

  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    setBusy(true); setError('')
    try {
      const r = mode === 'login' ? await auth.login(email.trim(), password) : await auth.register(email.trim(), password, name.trim())
      setUser(r.user)
    } catch (err: any) {
      setError(err?.message || 'Falha na autenticação.')
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="grid min-h-screen lg:grid-cols-[1.05fr_1fr]">
      {/* Painel-marca (escuro, SOC) */}
      <div className="relative hidden flex-col justify-between overflow-hidden p-10 lg:flex" style={{ background: 'linear-gradient(140deg, #0B1322 0%, #0E1A2C 50%, #091525 100%)' }}>
        <div className="pointer-events-none absolute inset-0" style={{
          background: 'radial-gradient(720px 300px at 85% -10%, rgba(16,185,129,.20), transparent 60%), radial-gradient(640px 320px at 10% 110%, rgba(14,165,233,.14), transparent 60%)',
        }} />
        <div className="pointer-events-none absolute inset-0 opacity-30" style={{
          backgroundImage: 'linear-gradient(rgba(148,163,184,.12) 1px, transparent 1px), linear-gradient(90deg, rgba(148,163,184,.12) 1px, transparent 1px)', backgroundSize: '42px 42px',
          maskImage: 'radial-gradient(circle at 40% 40%, black, transparent 80%)',
        }} />
        <div className="relative flex items-center gap-3">
          <LogoMark size={40} />
          <div>
            <div className="font-display text-2xl font-bold tracking-[.12em] text-white">CIS</div>
            <div className="mono text-[9px] tracking-[.22em] text-[#7E8CA3]">CODE INSPECTOR SECURITY</div>
          </div>
        </div>
        <div className="relative">
          <div className="mono mb-3 text-[10.5px] font-semibold tracking-[.2em] text-cyber uppercase">Security Operations Center</div>
          <h1 className="font-display text-[32px] leading-[1.15] font-bold text-white">Auditoria de código<br />fundamentada em <span className="text-cyber">evidências</span>.</h1>
          <p className="mt-4 max-w-sm text-[15px] leading-relaxed text-[#AEB9CC]">Identifique vulnerabilidades, exposição e riscos antes e depois de publicar — com validação humana e rastreabilidade.</p>
          <div className="mt-8 space-y-3">
            {HIGHLIGHTS.map((h) => (
              <div key={h.title} className="flex items-start gap-3">
                <span className="mt-0.5 grid h-8 w-8 shrink-0 place-items-center rounded-lg bg-cyber/15 text-cyber">{h.icon}</span>
                <div>
                  <div className="text-[13.5px] font-medium text-white">{h.title}</div>
                  <div className="text-[12.5px] text-[#8A97AD]">{h.text}</div>
                </div>
              </div>
            ))}
          </div>
        </div>
        <div className="mono relative flex items-center gap-2 text-[10.5px] tracking-[.14em] text-[#5C6B85]"><Boxes size={13} className="text-cyber" />WORKSPACE LOCAL · 127.0.0.1</div>
      </div>

      {/* Formulário (claro) */}
      <div className="flex items-center justify-center bg-[#EEF1F6] px-6 py-10">
        <div className="w-full max-w-[400px]">
          <div className="mb-7 flex items-center gap-2 lg:hidden"><LogoMark size={30} /><span className="font-display text-xl font-bold tracking-widest">CIS</span></div>
          <h2 className="font-display text-[26px] font-bold text-fg">{mode === 'login' ? 'Bem-vindo de volta' : 'Criar sua conta'}</h2>
          <p className="mt-1.5 text-[14px] text-muted">{mode === 'login' ? 'Entre para acessar o centro de auditorias.' : 'Cadastre-se para acompanhar as auditorias.'}</p>

          <form onSubmit={submit} className="mt-7 space-y-4">
            {mode === 'register' && (
              <label className="block">
                <span className="mb-1.5 block text-[12.5px] font-medium text-fg">Nome</span>
                <input className="input" value={name} onChange={(e) => setName(e.target.value)} placeholder="Seu nome" autoComplete="name" />
              </label>
            )}
            <label className="block">
              <span className="mb-1.5 block text-[12.5px] font-medium text-fg">E-mail</span>
              <div className="relative">
                <Mail size={16} className="absolute top-1/2 left-3 -translate-y-1/2 text-dim" />
                <input className="input pl-10" type="email" required value={email} onChange={(e) => setEmail(e.target.value)} placeholder="voce@empresa.com" autoComplete="username" />
              </div>
            </label>
            <label className="block">
              <span className="mb-1.5 block text-[12.5px] font-medium text-fg">Senha</span>
              <div className="relative">
                <LockKeyhole size={16} className="absolute top-1/2 left-3 -translate-y-1/2 text-dim" />
                <input className="input pl-10" type="password" required minLength={mode === 'register' ? 8 : undefined} value={password} onChange={(e) => setPassword(e.target.value)} placeholder="••••••••" autoComplete={mode === 'login' ? 'current-password' : 'new-password'} />
              </div>
              {mode === 'register' && <span className="mt-1 block text-[11.5px] text-dim">Mínimo de 8 caracteres.</span>}
            </label>

            {error && (
              <div className="flex items-start gap-2 rounded-xl border border-crit/30 bg-crit/10 px-3 py-2.5 text-[12.5px] text-[#b91c1c]">
                <AlertTriangle size={15} className="mt-0.5 shrink-0" />{error}
              </div>
            )}

            <Button type="submit" variant="primary" size="lg" loading={busy} icon={mode === 'login' ? <KeyRound size={16} /> : <ArrowRight size={16} />} className="w-full justify-center">
              {mode === 'login' ? 'Entrar' : 'Criar conta'}
            </Button>
          </form>

          {allowRegister && (
            <div className="mt-6 text-center text-[13px] text-muted">
              {mode === 'login' ? 'Ainda não tem conta?' : 'Já possui conta?'}{' '}
              <button className="font-semibold text-cyber hover:underline" onClick={() => { setError(''); setMode(mode === 'login' ? 'register' : 'login') }}>
                {mode === 'login' ? 'Criar conta' : 'Entrar'}
              </button>
            </div>
          )}
          <p className="mt-8 text-center text-[11px] text-dim">CIS · Code Inspector Security — plataforma local de auditoria defensiva.</p>
        </div>
      </div>
    </div>
  )
}
