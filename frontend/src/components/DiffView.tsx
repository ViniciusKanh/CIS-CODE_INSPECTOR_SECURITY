import { cx } from './ui'

/** Visualização de diff unificado (texto já mascarado pelo backend). */
export function DiffView({ diff, maxHeight = 420 }: { diff: string; maxHeight?: number }) {
  if (!diff.trim()) return <div className="rounded-xl border border-line p-4 text-sm text-muted">Sem diferenças.</div>
  return (
    <pre className="mono overflow-auto rounded-xl border border-line bg-ink-950 p-0 text-[12px] leading-[1.55]" style={{ maxHeight }}>
      {diff.split('\n').map((l, i) => (
        <div key={i} className={cx('px-3 whitespace-pre',
          l.startsWith('+++') || l.startsWith('---') ? 'text-muted' : l.startsWith('@@') ? 'bg-tech/10 text-tech' : l.startsWith('+') ? 'bg-cyber/10 text-[#86efac]' : l.startsWith('-') ? 'bg-crit/10 text-[#fca5a5]' : 'text-[#cbd5e1]')}>
          {l || ' '}
        </div>
      ))}
    </pre>
  )
}
