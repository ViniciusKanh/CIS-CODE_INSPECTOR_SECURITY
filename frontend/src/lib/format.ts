export const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'] as const
export type Severity = (typeof SEVERITIES)[number]

export const SEV_LABEL: Record<string, string> = { CRITICAL: 'Critical', HIGH: 'High', MEDIUM: 'Medium', LOW: 'Low', INFO: 'Informational' }
export const SEV_PT: Record<string, string> = { CRITICAL: 'Críticas', HIGH: 'Altas', MEDIUM: 'Médias', LOW: 'Baixas', INFO: 'Informativas' }
export const SEV_COLOR: Record<string, string> = { CRITICAL: '#EF4444', HIGH: '#F97316', MEDIUM: '#FACC15', LOW: '#38BDF8', INFO: '#94A3B8' }

export const STATE_LABEL: Record<string, string> = {
  REVIEW_REQUIRED: 'Revisão necessária', CONFIRMED: 'Confirmado', PROBABLE: 'Provável', SUSPECTED: 'Suspeito', FALSE_POSITIVE: 'Falso positivo',
  RISK_ACCEPTED: 'Risco aceito', IN_REMEDIATION: 'Em correção', FIXED: 'Corrigido', REOPENED: 'Reaberto',
}
export const STATUS_LABEL: Record<string, string> = {
  queued: 'Na fila', running: 'Em execução', completed: 'Concluída', failed: 'Falhou', cancelled: 'Cancelada',
  waiting: 'Aguardando', not_selected: 'Não selecionado', idle: 'Ocioso', unavailable: 'Indisponível', skipped: 'Ignorado', timeout: 'Tempo esgotado',
}
export const SOURCE_LABEL: Record<string, string> = { repo: 'Repositório', zip: 'ZIP', local: 'Local', file: 'Arquivo' }

export function fmtDate(iso?: string | null, withTime = true) {
  if (!iso) return '—'
  const d = new Date(iso)
  return d.toLocaleString('pt-BR', withTime ? { dateStyle: 'short', timeStyle: 'short' } : { dateStyle: 'short' })
}

export function ago(iso?: string | null) {
  if (!iso) return '—'
  const s = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000)
  if (s < 60) return 'agora'
  if (s < 3600) return `há ${Math.floor(s / 60)} min`
  if (s < 86400) return `há ${Math.floor(s / 3600)} h`
  return `há ${Math.floor(s / 86400)} d`
}

export function shortId(id?: string | null) {
  return id ? id.slice(0, 8) : '—'
}

export function scoreColor(v?: number | null) {
  if (v == null) return '#64748B'
  if (v >= 75) return '#00E5A0'
  if (v >= 50) return '#FACC15'
  if (v >= 25) return '#F97316'
  return '#EF4444'
}

export function sumCounts(c?: Record<string, number> | null) {
  return c ? Object.values(c).reduce((a, b) => a + b, 0) : 0
}
