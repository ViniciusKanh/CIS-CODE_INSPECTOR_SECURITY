import { useEffect, useState } from 'react'
import { RefreshCw, Zap } from 'lucide-react'
import { api } from '../lib/api'

type Model = { id: string; label: string; tier: string }
type ModelsResp = { provider: string; live: boolean; models: Model[]; tiers: Record<string, string>; note?: string }

const TIER_SEQ = ['potente', 'equilibrado', 'leve']

export function ModelSelect({ provider, value, onChange }: { provider: string; value: string; onChange: (v: string) => void }) {
  const [data, setData] = useState<ModelsResp | null>(null)
  const [loading, setLoading] = useState(false)
  const [err, setErr] = useState('')

  const load = () => {
    if (!provider || provider === 'none') { setData(null); return }
    setLoading(true); setErr('')
    api<ModelsResp>(`/ai/models/${provider}`)
      .then(setData)
      .catch((e) => setErr(e.message))
      .finally(() => setLoading(false))
  }
  useEffect(() => { load() /* eslint-disable-next-line */ }, [provider])

  if (provider === 'none') return <p className="text-[12px] text-dim">Selecione um provedor para escolher o modelo.</p>

  const byTier = (t: string) => (data?.models || []).filter((m) => m.tier === t)

  return (
    <div className="space-y-1.5">
      <div className="flex items-center gap-2">
        <select className="input mono" value={value} onChange={(e) => onChange(e.target.value)} disabled={loading}>
          <option value="">— modelo padrão do provedor —</option>
          {data && TIER_SEQ.filter((t) => byTier(t).length).map((t) => (
            <optgroup key={t} label={data.tiers[t] || t}>
              {byTier(t).map((m) => <option key={m.id} value={m.id}>{m.label}{m.label !== m.id ? ` · ${m.id}` : ''}</option>)}
            </optgroup>
          ))}
          {/* garante que um valor já salvo apareça mesmo fora da lista */}
          {value && !data?.models.some((m) => m.id === value) && <option value={value}>{value}</option>}
        </select>
        <button type="button" onClick={load} disabled={loading}
          className="inline-flex shrink-0 items-center gap-1.5 rounded-[10px] border border-line bg-white px-2.5 py-2 text-[12px] text-muted hover:text-fg disabled:opacity-50">
          <RefreshCw size={13} className={loading ? 'animate-spin' : ''} />Atualizar
        </button>
      </div>
      {data && (
        <p className="flex items-center gap-1.5 text-[11px] text-dim">
          {data.live
            ? <><Zap size={12} className="text-cyber" /> {data.models.length} modelos ativos da sua conta</>
            : <span className="text-medium">{data.note || 'catálogo offline'}</span>}
        </p>
      )}
      {err && <p className="text-[11px] text-crit">{err}</p>}
    </div>
  )
}
