// Cliente da API do CIS. Todas as escritas enviam X-CIS-Local (proteção CSRF do modo local).
export type Workspace = 'real' | 'demo'

const KEY = 'cis.workspace'

export function getWorkspace(): Workspace {
  try {
    return localStorage.getItem(KEY) === 'demo' ? 'demo' : 'real'
  } catch {
    return 'real'
  }
}

export function setWorkspace(ws: Workspace) {
  try {
    localStorage.setItem(KEY, ws)
  } catch {
    /* armazenamento indisponível: mantém em memória */
  }
}

export class ApiError extends Error {
  status: number
  constructor(message: string, status: number) {
    super(message)
    this.status = status
  }
}

export async function api<T = any>(path: string, options: RequestInit & { json?: unknown } = {}): Promise<T> {
  const headers: Record<string, string> = { 'X-CIS-Local': '1', 'X-CIS-Workspace': getWorkspace(), ...(options.headers as Record<string, string>) }
  let body = options.body
  if (options.json !== undefined) {
    headers['Content-Type'] = 'application/json'
    body = JSON.stringify(options.json)
  }
  const res = await fetch('/api' + path, { ...options, headers, body })
  if (!res.ok) {
    let msg = `Falha na requisição (${res.status}).`
    try {
      const data = await res.json()
      if (typeof data.detail === 'string') msg = data.detail
      else if (Array.isArray(data.detail)) msg = data.detail.map((d: any) => d.msg).join('; ')
    } catch {
      /* corpo não-JSON */
    }
    throw new ApiError(msg, res.status)
  }
  const ct = res.headers.get('content-type') || ''
  return (ct.includes('application/json') ? res.json() : res.text()) as Promise<T>
}

/** Download autenticado (cabeçalho de workspace) de um endpoint que retorna arquivo. */
export async function download(path: string, fallbackName: string) {
  const res = await fetch('/api' + path, { headers: { 'X-CIS-Workspace': getWorkspace() } })
  if (!res.ok) {
    let msg = `Falha no download (${res.status}).`
    try { msg = (await res.json()).detail || msg } catch { /* */ }
    throw new ApiError(msg, res.status)
  }
  const blob = await res.blob()
  const cd = res.headers.get('content-disposition') || ''
  const name = /filename="([^"]+)"/.exec(cd)?.[1] || fallbackName
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = name
  a.click()
  setTimeout(() => URL.revokeObjectURL(url), 2000)
}

export function streamUrl(auditId: string, after = 0) {
  return `/api/audits/${auditId}/stream?after=${after}&ws=${getWorkspace()}`
}
