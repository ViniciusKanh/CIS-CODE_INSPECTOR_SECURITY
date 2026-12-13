import { type ReactNode, useEffect, useMemo, useRef, useState } from 'react'
import { NavLink, useLocation, useNavigate } from 'react-router-dom'
import {
  Activity, Bell, Bot, Boxes, Bug, ChevronRight, Clock3, Code2, CornerDownLeft, FileText, FlaskConical, FolderGit2, GitCompareArrows, Home, KeyRound, LayoutDashboard,
  Crosshair, LogOut, Network, PlusCircle, Radar, Search, Settings, Shield, Sparkles, UserCog, Workflow, Wrench,
} from 'lucide-react'
import { api, type User, type Workspace } from '../lib/api'
import { ago } from '../lib/format'
import { useAuth } from '../lib/auth'
import { cx } from './ui'

export function LogoMark({ size = 34 }: { size?: number }) {
  return (
    <svg viewBox="0 0 64 64" width={size} height={size} aria-hidden="true">
      <defs><linearGradient id="cisbeam" gradientUnits="userSpaceOnUse" x1="36" y1="32" x2="51" y2="32"><stop offset="0" stopColor="#38BDF8" /><stop offset="1" stopColor="#A78BFA" /></linearGradient></defs>
      <path d="M54.5 19 32 6 9.5 19v26L32 58l22.5-13" fill="none" stroke="#00E5A0" strokeWidth="4.5" strokeLinecap="round" strokeLinejoin="round" />
      <circle cx="28" cy="32" r="8" fill="none" stroke="#38BDF8" strokeWidth="3.5" />
      <path d="M36 32h15" stroke="url(#cisbeam)" strokeWidth="3.5" strokeLinecap="round" />
      <circle cx="57" cy="32" r="3.6" fill="#A78BFA" /><circle cx="28" cy="32" r="2.4" fill="#00E5A0" />
    </svg>
  )
}

export function Avatar({ user, size = 34 }: { user: User; size?: number }) {
  const initials = (user.name || user.email || '?').trim().split(/\s+/).slice(0, 2).map((p) => p[0]?.toUpperCase()).join('')
  if (user.avatar) return <img src={user.avatar} alt="" width={size} height={size} className="rounded-full border border-line object-cover" style={{ width: size, height: size }} />
  return (
    <span className="grid place-items-center rounded-full font-display font-bold text-ink-950"
      style={{ width: size, height: size, fontSize: size * 0.4, background: 'linear-gradient(135deg,#00E5A0,#38BDF8)' }}>{initials}</span>
  )
}

const NAV: { group: string; items: { to: string; label: string; icon: ReactNode }[] }[] = [
  { group: 'Operações', items: [
    { to: '/', label: 'Command Center', icon: <LayoutDashboard size={16} /> },
    { to: '/projects', label: 'Project Registry', icon: <FolderGit2 size={16} /> },
    { to: '/scan/new', label: 'New Security Scan', icon: <PlusCircle size={16} /> },
    { to: '/live', label: 'Live Inspection', icon: <Radar size={16} /> },
    { to: '/agents', label: 'Agent Operations', icon: <Bot size={16} /> },
  ] },
  { group: 'Investigação', items: [
    { to: '/vulnerabilities', label: 'Vulnerability Explorer', icon: <Bug size={16} /> },
    { to: '/code', label: 'Code Intelligence', icon: <Code2 size={16} /> },
    { to: '/attack-surface', label: 'Attack Surface Map', icon: <Network size={16} /> },
    { to: '/threat', label: 'Attack Paths', icon: <Crosshair size={16} /> },
    { to: '/dependencies', label: 'Dependency Intelligence', icon: <Boxes size={16} /> },
    { to: '/secrets', label: 'Secrets Inspector', icon: <KeyRound size={16} /> },
    { to: '/architecture', label: 'Architecture Intelligence', icon: <Workflow size={16} /> },
  ] },
  { group: 'Inteligência', items: [
    { to: '/copilot', label: 'Security Copilot', icon: <Sparkles size={16} /> },
    { to: '/remediation', label: 'AI Remediation', icon: <Wrench size={16} /> },
  ] },
  { group: 'Governança', items: [
    { to: '/reports', label: 'Security Reports', icon: <FileText size={16} /> },
    { to: '/history', label: 'Audit History', icon: <GitCompareArrows size={16} /> },
    { to: '/automation', label: 'Security Automation', icon: <Clock3 size={16} /> },
    { to: '/settings', label: 'Settings', icon: <Settings size={16} /> },
  ] },
]

const ALL_ITEMS = NAV.flatMap((g) => g.items.map((it) => ({ ...it, group: g.group })))

function GlobalSearch() {
  const navigate = useNavigate()
  const [q, setQ] = useState('')
  const [open, setOpen] = useState(false)
  const [active, setActive] = useState(0)
  const ref = useRef<HTMLInputElement>(null)

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); ref.current?.focus() }
      if (e.key === 'Escape') { setOpen(false); ref.current?.blur() }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [])

  const results = useMemo(() => {
    const term = q.trim().toLowerCase()
    if (!term) return ALL_ITEMS.slice(0, 6)
    return ALL_ITEMS.filter((it) => it.label.toLowerCase().includes(term) || it.group.toLowerCase().includes(term)).slice(0, 8)
  }, [q])

  const go = (to: string) => { setOpen(false); setQ(''); navigate(to) }

  return (
    <div className="relative hidden flex-1 md:block" style={{ maxWidth: 440 }}>
      <Search size={15} className="pointer-events-none absolute top-1/2 left-3 -translate-y-1/2 text-dim" />
      <input ref={ref} value={q}
        onChange={(e) => { setQ(e.target.value); setOpen(true); setActive(0) }}
        onFocus={() => setOpen(true)}
        onBlur={() => setTimeout(() => setOpen(false), 120)}
        onKeyDown={(e) => {
          if (e.key === 'ArrowDown') { e.preventDefault(); setActive((a) => Math.min(a + 1, results.length - 1)) }
          else if (e.key === 'ArrowUp') { e.preventDefault(); setActive((a) => Math.max(a - 1, 0)) }
          else if (e.key === 'Enter' && results[active]) go(results[active].to)
        }}
        placeholder="Buscar projeto, vulnerabilidade, CVE, agente…"
        className="w-full rounded-full border border-line bg-slate-50 py-2.5 pr-16 pl-10 text-[13px] text-fg placeholder:text-dim focus:border-cyber focus:bg-white focus:outline-none" />
      <kbd className="mono absolute top-1/2 right-3 -translate-y-1/2 rounded border border-line bg-white px-1.5 py-0.5 text-[10px] text-dim">Ctrl K</kbd>
      {open && results.length > 0 && (
        <div className="panel absolute left-0 mt-2 w-full overflow-hidden p-1.5 shadow-2xl">
          {results.map((r, i) => (
            <button key={r.to} onMouseDown={(e) => { e.preventDefault(); go(r.to) }} onMouseEnter={() => setActive(i)}
              className={cx('flex w-full items-center gap-2.5 rounded-lg px-2.5 py-2 text-left text-[13px]', i === active ? 'bg-cyber/10 text-cyber' : 'text-muted hover:bg-ink-700')}>
              {r.icon}<span className="flex-1 truncate">{r.label}</span>
              <span className="mono text-[10px] text-dim">{r.group}</span>
              {i === active && <CornerDownLeft size={13} />}
            </button>
          ))}
        </div>
      )}
    </div>
  )
}

function Breadcrumb() {
  const { pathname } = useLocation()
  const match = ALL_ITEMS.find((it) => it.to === pathname)
    || ALL_ITEMS.find((it) => it.to !== '/' && pathname.startsWith(it.to))
  const extra: Record<string, { group: string; label: string }> = {
    '/profile': { group: 'Conta', label: 'Meu perfil' },
    '/admin': { group: 'Administração', label: 'Painel Admin' },
  }
  const info = match ? { group: match.group, label: match.label } : extra[pathname]
  return (
    <div className="hidden items-center gap-2 text-[13px] md:flex">
      <Home size={15} className="text-dim" />
      {info ? (
        <>
          <span className="text-dim">{info.group}</span>
          <ChevronRight size={14} className="text-dim" />
          <span className="font-medium text-fg">{info.label}</span>
        </>
      ) : <span className="font-medium text-fg">CIS</span>}
    </div>
  )
}

function UserMenu() {
  const { user, logout } = useAuth()
  const navigate = useNavigate()
  const [open, setOpen] = useState(false)
  const ref = useRef<HTMLDivElement>(null)
  useEffect(() => {
    const onClick = (e: MouseEvent) => { if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false) }
    document.addEventListener('mousedown', onClick)
    return () => document.removeEventListener('mousedown', onClick)
  }, [])
  if (!user) return null
  const go = (to: string) => { setOpen(false); navigate(to) }
  return (
    <div className="relative" ref={ref}>
      <button onClick={() => setOpen(!open)} className="flex items-center gap-2.5 rounded-full border border-line bg-ink-900 py-1 pr-3 pl-1 hover:border-line-strong">
        <Avatar user={user} size={30} />
        <span className="hidden text-left leading-tight sm:block">
          <span className="block max-w-[140px] truncate text-[12.5px] font-medium">{user.name || user.email}</span>
          <span className="mono block text-[10px] text-muted">{user.role === 'admin' ? 'Administrador' : 'Usuário'}</span>
        </span>
      </button>
      {open && (
        <div className="panel absolute right-0 mt-2 w-60 overflow-hidden p-1.5 shadow-2xl">
          <div className="flex items-center gap-2.5 border-b border-line px-2.5 pt-1.5 pb-2.5">
            <Avatar user={user} size={38} />
            <div className="min-w-0">
              <div className="truncate text-[13px] font-medium">{user.name || '—'}</div>
              <div className="mono truncate text-[10.5px] text-muted">{user.email}</div>
            </div>
          </div>
          <button onClick={() => go('/profile')} className="mt-1 flex w-full items-center gap-2.5 rounded-lg px-2.5 py-2 text-left text-[13px] text-muted hover:bg-ink-700 hover:text-fg"><UserCog size={15} />Meu perfil</button>
          {user.role === 'admin' && <button onClick={() => go('/admin')} className="flex w-full items-center gap-2.5 rounded-lg px-2.5 py-2 text-left text-[13px] text-muted hover:bg-ink-700 hover:text-fg"><Shield size={15} />Painel Admin</button>}
          <button onClick={() => go('/settings')} className="flex w-full items-center gap-2.5 rounded-lg px-2.5 py-2 text-left text-[13px] text-muted hover:bg-ink-700 hover:text-fg"><Settings size={15} />Configurações</button>
          <div className="my-1 border-t border-line" />
          <button onClick={() => { setOpen(false); logout() }} className="flex w-full items-center gap-2.5 rounded-lg px-2.5 py-2 text-left text-[13px] text-[#fca5a5] hover:bg-crit/10"><LogOut size={15} />Sair</button>
        </div>
      )}
    </div>
  )
}

export function Layout({ ws, onWorkspace, children }: { ws: Workspace; onWorkspace: (w: Workspace) => void; children: ReactNode }) {
  const [health, setHealth] = useState<any>(null)
  const [notes, setNotes] = useState<any[]>([])
  const [open, setOpen] = useState(false)
  const navigate = useNavigate()

  useEffect(() => {
    let alive = true
    const tick = () => {
      api('/health').then((h) => alive && setHealth(h)).catch(() => alive && setHealth(null))
      api<any[]>('/notifications').then((n) => alive && setNotes(n)).catch(() => {})
    }
    tick()
    const t = setInterval(tick, 10000)
    return () => { alive = false; clearInterval(t) }
  }, [ws])

  const unread = notes.filter((n) => !n.read).length
  return (
    <div className="flex min-h-full">
      <aside className="surface-dark sticky top-0 hidden h-screen w-[256px] shrink-0 flex-col border-r border-[#1E2A40] lg:flex">
        <div className="flex items-center gap-3 px-5 pt-5 pb-4">
          <LogoMark />
          <div>
            <div className="font-display text-xl leading-none font-bold tracking-[.12em] text-white">CIS</div>
            <div className="mono mt-1 text-[8.5px] tracking-[.2em] text-[#7E8CA3]">CODE INSPECTOR SECURITY</div>
          </div>
        </div>
        <nav className="flex-1 overflow-y-auto px-3 pb-4" aria-label="Navegação principal">
          {NAV.map((g) => (
            <div key={g.group} className="mt-3">
              <div className="mono px-3 pb-1.5 text-[9.5px] tracking-[.2em] text-[#5C6B85] uppercase">{g.group}</div>
              {g.items.map((it) => (
                <NavLink key={it.to} to={it.to} end={it.to === '/'}
                  className={({ isActive }) => cx('group mb-0.5 flex items-center gap-2.5 rounded-lg px-3 py-[8px] text-[13px] transition-colors',
                    isActive ? 'bg-cyber/15 text-cyber font-medium shadow-[inset_2px_0_0_#10B981]' : 'text-[#A6B2C6] hover:bg-white/5 hover:text-white')}>
                  {it.icon}<span className="truncate">{it.label}</span>
                </NavLink>
              ))}
            </div>
          ))}
        </nav>
        <div className="border-t border-[#1E2A40] px-5 py-3.5 text-[11px] text-[#A6B2C6]">
          <div className="flex items-center gap-2">
            <span className={cx('h-2 w-2 rounded-full', health ? 'bg-cyber animate-pulse-soft' : 'bg-crit')} />
            {health ? `Motor local · v${health.version}` : 'API indisponível'}
          </div>
          <div className="mono mt-1 text-[10px] text-[#5C6B85]">{health ? `worker ${health.worker} · 127.0.0.1` : 'verifique o backend'}</div>
        </div>
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex items-center gap-4 border-b border-line bg-white/85 px-5 py-2.5 backdrop-blur lg:px-8">
          <div className="flex items-center gap-2 lg:hidden"><LogoMark size={26} /></div>
          <Breadcrumb />
          <GlobalSearch />
          <div className="ml-auto flex items-center gap-2">
            <div className="hidden rounded-[10px] border border-line bg-ink-900 p-0.5 sm:inline-flex" role="group" aria-label="Workspace">
              {(['real', 'demo'] as Workspace[]).map((w) => (
                <button key={w} onClick={() => onWorkspace(w)}
                  className={cx('flex items-center gap-1.5 rounded-lg px-2.5 py-1 text-xs', ws === w ? (w === 'demo' ? 'bg-ai/20 text-ai' : 'bg-cyber/15 text-cyber') : 'text-muted hover:text-fg')}>
                  {w === 'demo' ? <FlaskConical size={13} /> : <Activity size={13} />}{w === 'demo' ? 'Demonstração' : 'Real'}
                </button>
              ))}
            </div>
            <div className="relative">
              <button className="relative rounded-lg border border-line bg-ink-900 p-2 text-muted hover:text-fg" onClick={() => { setOpen(!open); if (!open && unread) api('/notifications/read', { method: 'POST' }).catch(() => {}) }} aria-label="Notificações">
                <Bell size={15} />
                {unread > 0 && <span className="absolute -top-1 -right-1 rounded-full bg-crit px-1 text-[9px] font-bold">{unread}</span>}
              </button>
              {open && (
                <div className="panel absolute right-0 mt-2 max-h-96 w-80 overflow-auto p-2 shadow-2xl">
                  {notes.length === 0 && <div className="p-4 text-center text-xs text-muted">Sem notificações.</div>}
                  {notes.map((n) => (
                    <button key={n.id} onClick={() => { setOpen(false); if (n.link) navigate(n.link.replace('/audits/', '/live/')) }} className="block w-full rounded-lg p-2.5 text-left hover:bg-ink-700">
                      <div className={cx('text-[12.5px] font-medium', n.level === 'error' ? 'text-high' : 'text-fg')}>{n.title}</div>
                      <div className="text-[11.5px] text-muted">{n.message}</div>
                      <div className="mono mt-1 text-[10px] text-dim">{ago(n.at)}</div>
                    </button>
                  ))}
                </div>
              )}
            </div>
            <UserMenu />
          </div>
        </header>
        {ws === 'demo' && (
          <div className="flex items-center gap-2 border-b border-ai/20 bg-ai/10 px-5 py-1.5 text-[12px] text-[#6d28d9] lg:px-8">
            <FlaskConical size={14} /> <strong>MODO DEMONSTRAÇÃO</strong> — projetos sintéticos auditados pelo motor real em um banco separado. Nada aqui representa um sistema real.
          </div>
        )}
        <main className="mx-auto w-full max-w-[1500px] flex-1 px-5 py-7 lg:px-8">{children}</main>
        <footer className="border-t border-line px-8 py-3 text-[11px] text-dim">CIS · Code Inspector Security — resultados heurísticos exigem validação humana. A ausência de achados não comprova segurança.</footer>
      </div>
    </div>
  )
}
