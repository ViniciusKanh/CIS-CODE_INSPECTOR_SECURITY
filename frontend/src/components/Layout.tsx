import { type ReactNode, useEffect, useState } from 'react'
import { NavLink, useNavigate } from 'react-router-dom'
import {
  Activity, Bell, Bot, Boxes, Bug, Clock3, Code2, FileText, FlaskConical, FolderGit2, GitCompareArrows, KeyRound, LayoutDashboard,
  Network, PlusCircle, Radar, Settings, ShieldCheck, Sparkles, Workflow, Wrench,
} from 'lucide-react'
import { api, type Workspace } from '../lib/api'
import { ago } from '../lib/format'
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
      <aside className="sticky top-0 hidden h-screen w-[252px] shrink-0 flex-col border-r border-line bg-ink-950/85 backdrop-blur lg:flex">
        <div className="flex items-center gap-3 px-5 pt-5 pb-4">
          <LogoMark />
          <div>
            <div className="font-display text-xl leading-none font-bold tracking-[.12em]">CIS</div>
            <div className="mono mt-1 text-[8.5px] tracking-[.2em] text-muted">CODE INSPECTOR SECURITY</div>
          </div>
        </div>
        <nav className="flex-1 overflow-y-auto px-3 pb-4" aria-label="Navegação principal">
          {NAV.map((g) => (
            <div key={g.group} className="mt-3">
              <div className="mono px-3 pb-1.5 text-[9.5px] tracking-[.2em] text-dim uppercase">{g.group}</div>
              {g.items.map((it) => (
                <NavLink key={it.to} to={it.to} end={it.to === '/'}
                  className={({ isActive }) => cx('group mb-0.5 flex items-center gap-2.5 rounded-lg px-3 py-[7px] text-[13px] transition-colors',
                    isActive ? 'bg-cyber/10 text-cyber shadow-[inset_2px_0_0_#00E5A0]' : 'text-muted hover:bg-ink-800 hover:text-fg')}>
                  {it.icon}<span className="truncate">{it.label}</span>
                </NavLink>
              ))}
            </div>
          ))}
        </nav>
        <div className="border-t border-line px-5 py-3.5 text-[11px] text-muted">
          <div className="flex items-center gap-2">
            <span className={cx('h-2 w-2 rounded-full', health ? 'bg-cyber animate-pulse-soft' : 'bg-crit')} />
            {health ? `Motor local · v${health.version}` : 'API indisponível'}
          </div>
          <div className="mono mt-1 text-[10px] text-dim">{health ? `worker ${health.worker} · 127.0.0.1` : 'verifique o backend'}</div>
        </div>
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex items-center gap-3 border-b border-line bg-ink-950/80 px-5 py-2.5 backdrop-blur lg:px-8">
          <div className="flex items-center gap-2 lg:hidden"><LogoMark size={26} /><span className="font-display font-bold tracking-widest">CIS</span></div>
          <div className="mono hidden items-center gap-2 text-[10.5px] tracking-[.16em] text-dim md:flex"><ShieldCheck size={13} className="text-cyber" />SECURITY OPERATIONS · LOCAL WORKSPACE</div>
          <div className="ml-auto flex items-center gap-2">
            <div className="inline-flex rounded-[10px] border border-line bg-ink-900 p-0.5" role="group" aria-label="Workspace">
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
          </div>
        </header>
        {ws === 'demo' && (
          <div className="flex items-center gap-2 border-b border-ai/30 bg-ai/10 px-5 py-1.5 text-[12px] text-[#ddd6fe] lg:px-8">
            <FlaskConical size={14} /> <strong>MODO DEMONSTRAÇÃO</strong> — projetos sintéticos auditados pelo motor real em um banco separado. Nada aqui representa um sistema real.
          </div>
        )}
        <main className="mx-auto w-full max-w-[1500px] flex-1 px-5 py-7 lg:px-8">{children}</main>
        <footer className="border-t border-line px-8 py-3 text-[11px] text-dim">CIS · Code Inspector Security — resultados heurísticos exigem validação humana. A ausência de achados não comprova segurança.</footer>
      </div>
    </div>
  )
}
