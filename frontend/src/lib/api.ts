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
  const res = await fetch('/api' + path, { ...options, headers, body, credentials: 'same-origin' })
  if (res.status === 401 && !path.startsWith('/auth/') && path !== '/bootstrap') {
    // Sessão ausente/expirada: avisa a casca de autenticação para voltar ao login.
    window.dispatchEvent(new CustomEvent('cis:unauthorized'))
  }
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

// ---------------------------------------------------------------- autenticação e contas
export type User = { id: string; email: string; name: string; role: 'admin' | 'user'; avatar?: string; must_change?: boolean; last_login?: string | null }
export type Bootstrap = { users_exist: boolean; allow_register: boolean; require_auth: boolean; vault: boolean; version: string; branding: { product_name: string; org: string }; user: User | null }

export const auth = {
  bootstrap: () => api<Bootstrap>('/bootstrap'),
  me: () => api<{ user: User | null }>('/auth/me'),
  login: (email: string, password: string) => api<{ user: User }>('/auth/login', { method: 'POST', json: { email, password } }),
  register: (email: string, password: string, name: string) => api<{ user: User }>('/auth/register', { method: 'POST', json: { email, password, name } }),
  logout: () => api('/auth/logout', { method: 'POST' }),
  updateProfile: (body: { name?: string; avatar?: string }) => api<User>('/auth/me', { method: 'PATCH', json: body }),
  changePassword: (current_password: string, new_password: string) => api('/auth/password', { method: 'POST', json: { current_password, new_password } }),
}

export const admin = {
  listUsers: () => api<User[]>('/admin/users'),
  createUser: (body: { email: string; password: string; name: string; role: string }) => api<User>('/admin/users', { method: 'POST', json: body }),
  patchUser: (id: string, body: { name?: string; role?: string; disabled?: boolean }) => api<User>(`/admin/users/${id}`, { method: 'PATCH', json: body }),
  deleteUser: (id: string) => api(`/admin/users/${id}`, { method: 'DELETE' }),
  getConfig: () => api<any>('/admin/config'),
  setConfig: (section: string, values: any) => api(`/admin/config/${section}`, { method: 'PUT', json: values }),
  setAiKey: (provider: string, key: string) => api<{ stored: boolean; location: string }>('/admin/ai-key', { method: 'PUT', json: { provider, key } }),
  deleteAiKey: (provider: string) => api(`/admin/ai-key/${provider}`, { method: 'DELETE' }),
  setTurso: (body: { enabled: boolean; database_url: string; auth_token: string; sync: boolean }) => api<any>('/admin/turso', { method: 'PUT', json: body }),
}
