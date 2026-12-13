// Gráficos padronizados (Recharts) com a paleta do CIS.
import { Area, AreaChart, Bar, BarChart, CartesianGrid, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { SEV_COLOR, SEV_LABEL } from '../lib/format'

const tooltipStyle = { background: '#0D1424', border: '1px solid #233249', borderRadius: 10, fontSize: 12, color: '#F1F5F9' }
const axis = { stroke: '#64748B', fontSize: 11, tickLine: false, axisLine: false }

export function SeverityBars({ counts, height = 190 }: { counts: Record<string, number>; height?: number }) {
  const data = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'].map((s) => ({ s, label: SEV_LABEL[s], v: counts?.[s] || 0 }))
  return (
    <ResponsiveContainer width="100%" height={height}>
      <BarChart data={data} margin={{ top: 8, right: 4, left: -20, bottom: 0 }}>
        <CartesianGrid stroke="#1A2740" vertical={false} />
        <XAxis dataKey="label" {...axis} />
        <YAxis allowDecimals={false} {...axis} />
        <Tooltip contentStyle={tooltipStyle} cursor={{ fill: 'rgba(56,189,248,.06)' }} formatter={(v) => [v as number, 'abertas']} />
        <Bar dataKey="v" radius={[6, 6, 0, 0]} maxBarSize={44}>
          {data.map((d) => <Cell key={d.s} fill={SEV_COLOR[d.s]} />)}
        </Bar>
      </BarChart>
    </ResponsiveContainer>
  )
}

export function TrendChart({ data, height = 190 }: { data: { label: string; score: number | null; high: number }[]; height?: number }) {
  return (
    <ResponsiveContainer width="100%" height={height}>
      <AreaChart data={data} margin={{ top: 8, right: 8, left: -20, bottom: 0 }}>
        <defs>
          <linearGradient id="gScore" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stopColor="#00E5A0" stopOpacity={0.35} /><stop offset="1" stopColor="#00E5A0" stopOpacity={0} /></linearGradient>
          <linearGradient id="gHigh" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stopColor="#F97316" stopOpacity={0.3} /><stop offset="1" stopColor="#F97316" stopOpacity={0} /></linearGradient>
        </defs>
        <CartesianGrid stroke="#1A2740" vertical={false} />
        <XAxis dataKey="label" {...axis} />
        <YAxis {...axis} />
        <Tooltip contentStyle={tooltipStyle} />
        <Area type="monotone" dataKey="score" name="Indicador" stroke="#00E5A0" strokeWidth={2} fill="url(#gScore)" />
        <Area type="monotone" dataKey="high" name="Critical + High" stroke="#F97316" strokeWidth={2} fill="url(#gHigh)" />
      </AreaChart>
    </ResponsiveContainer>
  )
}

export function HBars({ data, color = '#38BDF8', height }: { data: { name: string; value: number }[]; color?: string; height?: number }) {
  const max = Math.max(1, ...data.map((d) => d.value))
  return (
    <div className="space-y-2" style={{ height }}>
      {data.map((d) => (
        <div key={d.name} className="grid grid-cols-[120px_1fr_32px] items-center gap-3 text-[12.5px]">
          <span className="truncate text-muted" title={d.name}>{d.name}</span>
          <div className="h-2 rounded-full bg-ink-700"><div className="h-2 rounded-full" style={{ width: `${(d.value / max) * 100}%`, background: color }} /></div>
          <span className="mono text-right text-xs tabular-nums">{d.value}</span>
        </div>
      ))}
    </div>
  )
}
