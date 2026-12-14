// Design system do CIS: componentes reutilizáveis.
import { type ReactNode, type ButtonHTMLAttributes, useState } from 'react'
import { AlertTriangle, Inbox, Loader2, X } from 'lucide-react'
import { SEV_COLOR, SEV_LABEL, STATE_LABEL, STATUS_LABEL, scoreColor } from '../lib/format'

export function cx(...c: (string | false | null | undefined)[]) {
  return c.filter(Boolean).join(' ')
}

export function Panel({ title, eyebrow, actions, children, className, pad = true }: { title?: ReactNode; eyebrow?: string; actions?: ReactNode; children: ReactNode; className?: string; pad?: boolean }) {
  return (
    <section className={cx('panel', className)}>
      {(title || actions || eyebrow) && (
        <header className="flex items-start justify-between gap-3 px-5 pt-4 pb-3">
          <div>
            {eyebrow && <div className="eyebrow mb-1">{eyebrow}</div>}
            {title && <h3 className="font-display text-[15px] font-semibold tracking-tight text-fg">{title}</h3>}
          </div>
          {actions && <div className="flex shrink-0 items-center gap-2">{actions}</div>}
        </header>
      )}
      <div className={pad ? 'px-5 pb-5' : ''}>{children}</div>
    </section>
  )
}

export function PageHeader({ eyebrow, title, subtitle, actions }: { eyebrow: string; title: string; subtitle?: ReactNode; actions?: ReactNode }) {
  return (
    <div className="relative mb-6 overflow-hidden rounded-2xl" style={{ background: 'linear-gradient(115deg, #091826 0%, #0B2230 42%, #081423 72%, #060F1C 100%)' }}>
      {/* banner SOC on-brand (sem imagens de terceiros): cena escura com brilho, malha e radar em SVG */}
      <div className="pointer-events-none absolute inset-0" style={{
        background: 'radial-gradient(720px 280px at 82% -35%, rgba(16,185,129,.28), transparent 62%), radial-gradient(620px 260px at 104% 120%, rgba(14,165,233,.18), transparent 60%), radial-gradient(400px 200px at 50% 140%, rgba(16,185,129,.10), transparent 70%)',
      }} />
      <div className="pointer-events-none absolute inset-0" style={{ boxShadow: 'inset 0 0 120px rgba(0,0,0,.45)' }} />
      <div className="pointer-events-none absolute inset-0 opacity-[.35]" style={{
        backgroundImage: 'linear-gradient(rgba(148,163,184,.14) 1px, transparent 1px), linear-gradient(90deg, rgba(148,163,184,.14) 1px, transparent 1px)',
        backgroundSize: '40px 40px', maskImage: 'linear-gradient(90deg, transparent, black 45%, black)',
      }} />
      <svg className="pointer-events-none absolute top-1/2 right-6 hidden h-[220px] -translate-y-1/2 opacity-60 md:block" viewBox="0 0 220 220" fill="none" aria-hidden="true">
        <circle cx="150" cy="110" r="90" stroke="#10B981" strokeOpacity=".18" />
        <circle cx="150" cy="110" r="62" stroke="#10B981" strokeOpacity=".22" />
        <circle cx="150" cy="110" r="34" stroke="#38BDF8" strokeOpacity=".25" />
        <circle cx="150" cy="110" r="3.5" fill="#10B981" />
        <circle cx="206" cy="78" r="2.5" fill="#38BDF8" /><circle cx="96" cy="150" r="2.5" fill="#10B981" /><circle cx="186" cy="150" r="2" fill="#A78BFA" />
        <path d="M150 110 L206 78 M150 110 L96 150 M150 110 L186 150" stroke="#2A3A54" strokeWidth="1" />
      </svg>
      <div className="absolute top-0 left-0 h-full w-1.5 bg-cyber" />
      <div className="relative flex flex-wrap items-end justify-between gap-4 px-7 py-6 pl-8">
        <div>
          <div className="mono mb-2 text-[10.5px] font-semibold tracking-[.18em] text-cyber uppercase">{eyebrow}</div>
          <h1 className="font-display text-[28px] leading-tight font-bold tracking-tight text-white">{title}<span className="text-cyber">.</span></h1>
          {subtitle && <p className="mt-1.5 max-w-3xl text-sm text-[#AEB9CC]">{subtitle}</p>}
        </div>
        {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
      </div>
    </div>
  )
}

type BtnProps = ButtonHTMLAttributes<HTMLButtonElement> & { variant?: 'primary' | 'ghost' | 'danger' | 'subtle'; icon?: ReactNode; loading?: boolean; size?: 'sm' | 'md' | 'lg' }
export function Button({ variant = 'ghost', icon, loading, size = 'md', className, children, disabled, ...rest }: BtnProps) {
  const base = 'inline-flex items-center justify-center gap-2 rounded-[10px] font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-45'
  const sizes = size === 'sm' ? 'px-2.5 py-1.5 text-xs' : size === 'lg' ? 'px-4 py-2.5 text-sm' : 'px-3.5 py-2 text-[13px]'
  const variants = {
    primary: 'bg-cyber text-white hover:bg-[#0ea371] shadow-[0_1px_2px_rgba(16,185,129,.35)]',
    ghost: 'border border-line bg-white text-fg hover:border-line-strong hover:bg-ink-800',
    subtle: 'text-muted hover:bg-ink-800 hover:text-fg',
    danger: 'border border-crit/40 bg-crit/10 text-[#dc2626] hover:bg-crit/15',
  }
  return (
    <button className={cx(base, sizes, variants[variant], className)} disabled={disabled || loading} {...rest}>
      {loading ? <Loader2 size={14} className="animate-spin" /> : icon}
      {children}
    </button>
  )
}

export function SeverityBadge({ sev, compact }: { sev: string; compact?: boolean }) {
  const c = SEV_COLOR[sev] || '#94A3B8'
  return (
    <span className="mono inline-flex items-center gap-1.5 rounded-md border px-1.5 py-0.5 text-[10.5px] font-semibold tracking-wide uppercase"
      style={{ color: c, borderColor: c + '55', background: c + '14' }}>
      <span className="h-1.5 w-1.5 rounded-full" style={{ background: c }} />
      {compact ? sev.slice(0, 4) : SEV_LABEL[sev] || sev}
    </span>
  )
}

const CONF: Record<string, string> = { HIGH: 'bg-cyber', MEDIUM: 'bg-tech', LOW: 'bg-dim' }
export function Confidence({ value }: { value: string }) {
  const n = value === 'HIGH' ? 3 : value === 'MEDIUM' ? 2 : 1
  return (
    <span className="inline-flex items-center gap-1.5 text-xs text-muted" title={`Confiança ${value}`}>
      <span className="flex gap-0.5">{[1, 2, 3].map((i) => <span key={i} className={cx('h-3 w-1 rounded-sm', i <= n ? CONF[value] : 'bg-line')} />)}</span>
      <span className="mono text-[10.5px]">{value === 'HIGH' ? 'Alta' : value === 'MEDIUM' ? 'Média' : 'Baixa'}</span>
    </span>
  )
}

const STATE_STYLE: Record<string, string> = {
  REVIEW_REQUIRED: 'text-muted border-line', CONFIRMED: 'text-crit border-crit/40', PROBABLE: 'text-high border-high/40', SUSPECTED: 'text-medium border-medium/40',
  FALSE_POSITIVE: 'text-dim border-line', RISK_ACCEPTED: 'text-ai border-ai/40', IN_REMEDIATION: 'text-tech border-tech/40', FIXED: 'text-cyber border-cyber/40', REOPENED: 'text-high border-high/40',
}
export function StatePill({ state }: { state: string }) {
  return <span className={cx('rounded-full border px-2 py-0.5 text-[11px] whitespace-nowrap', STATE_STYLE[state] || 'text-muted border-line')}>{STATE_LABEL[state] || state}</span>
}

const STATUS_STYLE: Record<string, string> = {
  completed: 'text-cyber', running: 'text-tech', queued: 'text-medium', failed: 'text-crit', cancelled: 'text-dim', waiting: 'text-medium',
  unavailable: 'text-dim', skipped: 'text-muted', timeout: 'text-high', idle: 'text-dim', not_selected: 'text-dim',
}
export function StatusDot({ status, label }: { status: string; label?: string }) {
  const live = status === 'running' || status === 'queued'
  return (
    <span className={cx('inline-flex items-center gap-1.5 text-xs', STATUS_STYLE[status] || 'text-muted')}>
      <span className={cx('h-2 w-2 rounded-full bg-current', live && 'animate-pulse-soft')} />
      {label ?? STATUS_LABEL[status] ?? status}
    </span>
  )
}

export function Stat({ label, value, hint, accent, icon }: { label: string; value: ReactNode; hint?: ReactNode; accent?: string; icon?: ReactNode }) {
  return (
    <div className="panel panel-hover relative overflow-hidden p-4">
      <div className="absolute inset-x-0 top-0 h-px" style={{ background: `linear-gradient(90deg, transparent, ${accent || '#233249'}, transparent)` }} />
      <div className="flex items-center justify-between text-muted">
        <span className="mono text-[10.5px] tracking-[.14em] uppercase">{label}</span>
        {icon}
      </div>
      <div className="font-display mt-2 text-[28px] font-bold tabular-nums" style={{ color: accent }}>{value}</div>
      {hint && <div className="mt-0.5 text-xs text-dim">{hint}</div>}
    </div>
  )
}

export function ScoreRing({ value, size = 132, label = 'Postura' }: { value: number | null | undefined; size?: number; label?: string }) {
  const r = size / 2 - 10
  const c = 2 * Math.PI * r
  const v = value ?? 0
  const color = scoreColor(value)
  return (
    <div className="relative" style={{ width: size, height: size }}>
      <svg width={size} height={size} className="-rotate-90">
        <circle cx={size / 2} cy={size / 2} r={r} stroke="#1A2740" strokeWidth="9" fill="none" />
        <circle cx={size / 2} cy={size / 2} r={r} stroke={color} strokeWidth="9" fill="none" strokeLinecap="round" strokeDasharray={c} strokeDashoffset={c * (1 - v / 100)}
          style={{ filter: `drop-shadow(0 0 6px ${color}66)`, transition: 'stroke-dashoffset .6s' }} />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span className="font-display text-3xl font-bold tabular-nums" style={{ color }}>{value ?? '—'}</span>
        <span className="mono text-[9.5px] tracking-[.16em] text-muted uppercase">{label}</span>
      </div>
    </div>
  )
}

export function Progress({ value, live }: { value: number; live?: boolean }) {
  return (
    <div className={cx('h-1.5 w-full overflow-hidden rounded-full bg-ink-700', live && 'scanbar')}>
      <div className="h-full rounded-full bg-gradient-to-r from-cyber to-tech transition-all duration-500" style={{ width: `${Math.round(Math.min(1, Math.max(0, value)) * 100)}%` }} />
    </div>
  )
}

export function Empty({ title, children, icon }: { title: string; children?: ReactNode; icon?: ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center gap-2 px-6 py-10 text-center">
      <div className="rounded-xl border border-line bg-ink-900 p-3 text-dim">{icon || <Inbox size={22} />}</div>
      <div className="font-display text-sm font-semibold">{title}</div>
      {children && <div className="max-w-md text-xs text-muted">{children}</div>}
    </div>
  )
}

export function Loading({ label = 'Carregando…' }: { label?: string }) {
  return <div className="flex items-center gap-2 p-6 text-sm text-muted"><Loader2 size={16} className="animate-spin text-cyber" />{label}</div>
}

export function ErrorBox({ error, onRetry }: { error: string; onRetry?: () => void }) {
  return (
    <div className="flex items-start gap-3 rounded-xl border border-crit/40 bg-crit/10 p-3 text-sm text-[#fecaca]">
      <AlertTriangle size={16} className="mt-0.5 shrink-0" />
      <div className="flex-1">{error}</div>
      {onRetry && <Button size="sm" onClick={onRetry}>Tentar novamente</Button>}
    </div>
  )
}

export function Notice({ children, tone = 'info', icon }: { children: ReactNode; tone?: 'info' | 'warn' | 'ai' | 'ok'; icon?: ReactNode }) {
  const tones = { info: 'border-tech/30 bg-tech/5 text-[#bae6fd]', warn: 'border-medium/30 bg-medium/5 text-[#fef08a]', ai: 'border-ai/30 bg-ai/5 text-[#ddd6fe]', ok: 'border-cyber/30 bg-cyber/5 text-[#a7f3d0]' }
  return <div className={cx('flex items-start gap-2.5 rounded-xl border px-3.5 py-2.5 text-[12.5px] leading-relaxed', tones[tone])}>{icon}<div>{children}</div></div>
}

export function Tabs<T extends string>({ value, onChange, items }: { value: T; onChange: (v: T) => void; items: { id: T; label: ReactNode; count?: number }[] }) {
  return (
    <div className="inline-flex rounded-[11px] border border-line bg-ink-950/70 p-1">
      {items.map((it) => (
        <button key={it.id} onClick={() => onChange(it.id)}
          className={cx('rounded-lg px-3 py-1.5 text-[12.5px] transition-colors', value === it.id ? 'bg-ink-700 text-fg shadow-inner' : 'text-muted hover:text-fg')}>
          {it.label}{it.count != null && <span className="mono ml-1.5 text-[10.5px] text-dim">{it.count}</span>}
        </button>
      ))}
    </div>
  )
}

export function Field({ label, hint, children }: { label: string; hint?: ReactNode; children: ReactNode }) {
  return (
    <label className="block">
      <span className="mb-1.5 block text-xs font-medium text-muted">{label}</span>
      {children}
      {hint && <span className="mt-1 block text-[11px] text-dim">{hint}</span>}
    </label>
  )
}

export function Toggle({ checked, onChange, label, hint, disabled }: { checked: boolean; onChange: (v: boolean) => void; label: ReactNode; hint?: ReactNode; disabled?: boolean }) {
  return (
    <label className={cx('flex cursor-pointer items-start gap-3', disabled && 'cursor-not-allowed opacity-50')}>
      <button type="button" role="switch" aria-checked={checked} disabled={disabled} onClick={() => onChange(!checked)}
        className={cx('relative mt-0.5 h-5 w-9 shrink-0 rounded-full border transition-colors', checked ? 'border-cyber bg-cyber/30' : 'border-line bg-ink-950')}>
        <span className={cx('absolute top-0.5 h-3.5 w-3.5 rounded-full transition-all', checked ? 'left-[18px] bg-cyber' : 'left-0.5 bg-dim')} />
      </button>
      <span><span className="block text-[13px]">{label}</span>{hint && <span className="block text-[11.5px] text-dim">{hint}</span>}</span>
    </label>
  )
}

export function Modal({ open, onClose, title, children, wide }: { open: boolean; onClose: () => void; title: string; children: ReactNode; wide?: boolean }) {
  if (!open) return null
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-ink-950/80 p-4 backdrop-blur-sm" onClick={onClose}>
      <div className={cx('panel max-h-[90vh] w-full overflow-auto', wide ? 'max-w-4xl' : 'max-w-lg')} onClick={(e) => e.stopPropagation()} role="dialog" aria-modal="true" aria-label={title}>
        <div className="flex items-center justify-between border-b border-line px-5 py-3.5">
          <h3 className="font-display font-semibold">{title}</h3>
          <button onClick={onClose} className="rounded-md p-1 text-muted hover:bg-ink-700 hover:text-fg" aria-label="Fechar"><X size={16} /></button>
        </div>
        <div className="p-5">{children}</div>
      </div>
    </div>
  )
}

export function KV({ items }: { items: [ReactNode, ReactNode][] }) {
  return (
    <dl className="grid grid-cols-[minmax(110px,auto)_1fr] gap-x-4 gap-y-2 text-[13px]">
      {items.map(([k, v], i) => <div key={i} className="contents"><dt className="text-muted">{k}</dt><dd className="min-w-0 break-words">{v}</dd></div>)}
    </dl>
  )
}

export function SeverityBar({ counts }: { counts?: Record<string, number> | null }) {
  const order = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']
  const total = order.reduce((a, s) => a + (counts?.[s] || 0), 0)
  if (!counts || !total) return <div className="h-1.5 w-full rounded-full bg-ink-700" />
  return (
    <div className="flex h-1.5 w-full overflow-hidden rounded-full bg-ink-700" title={order.map((s) => `${s}: ${counts[s] || 0}`).join(' · ')}>
      {order.map((s) => counts[s] ? <div key={s} style={{ width: `${(counts[s] / total) * 100}%`, background: SEV_COLOR[s] }} /> : null)}
    </div>
  )
}

export function Copy({ text }: { text: string }) {
  const [done, setDone] = useState(false)
  return (
    <button className="mono text-[11px] text-dim hover:text-cyber" onClick={() => { navigator.clipboard?.writeText(text).then(() => { setDone(true); setTimeout(() => setDone(false), 1200) }) }}>
      {done ? 'copiado' : 'copiar'}
    </button>
  )
}

/** Renderiza markdown simples com segurança (sem HTML): parágrafos, listas, **negrito** e `código`. */
export function SafeMarkdown({ text }: { text: string }) {
  const inline = (s: string, key: number) => {
    const parts = s.split(/(`[^`]+`|\*\*[^*]+\*\*)/g)
    return <span key={key}>{parts.map((p, i) => p.startsWith('`') ? <code key={i}>{p.slice(1, -1)}</code> : p.startsWith('**') ? <strong key={i} className="text-fg">{p.slice(2, -2)}</strong> : <span key={i}>{p}</span>)}</span>
  }
  return (
    <div className="md text-[13.5px] leading-relaxed text-[#cbd5e1]">
      {text.split('\n').map((line, i) => {
        if (line.startsWith('### ')) return <h4 key={i} className="font-display mt-3 text-[14px] font-semibold text-fg">{inline(line.slice(4), i)}</h4>
        if (line.startsWith('## ')) return <h3 key={i} className="font-display mt-4 border-b border-line pb-1 text-[16px] font-semibold text-cyber">{inline(line.slice(3), i)}</h3>
        if (line.startsWith('# ')) return <h2 key={i} className="font-display text-[20px] font-bold text-fg">{inline(line.slice(2), i)}</h2>
        if (line.startsWith('> ')) return <p key={i} className="rounded-md border-l-2 border-medium bg-medium/5 px-2 py-1 text-[12.5px] text-[#fef08a]">{inline(line.slice(2), i)}</p>
        if (line.startsWith('|')) return /^\|[\s|-]+\|$/.test(line) ? null : <div key={i} className="mono text-[11.5px] whitespace-pre-wrap text-muted">{line}</div>
        if (line.startsWith('- ')) return <li key={i}>{inline(line.slice(2), i)}</li>
        return line.trim() ? <p key={i}>{inline(line, i)}</p> : <div key={i} className="h-1" />
      })}
    </div>
  )
}
