import { useCallback, useEffect, useRef, useState } from 'react'
import { api } from './api'

/** Carrega um recurso da API com estado de carregamento, erro e recarga. */
export function useApi<T = any>(path: string | null, deps: unknown[] = [], intervalMs = 0) {
  const [data, setData] = useState<T | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [loading, setLoading] = useState<boolean>(!!path)
  const mounted = useRef(true)

  const load = useCallback(async (silent = false) => {
    if (!path) return
    if (!silent) setLoading(true)
    try {
      const d = await api<T>(path)
      if (mounted.current) { setData(d); setError(null) }
    } catch (e: any) {
      if (mounted.current) setError(e.message || 'Erro desconhecido.')
    } finally {
      if (mounted.current) setLoading(false)
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [path, ...deps])

  useEffect(() => {
    mounted.current = true
    load()
    if (!intervalMs) return () => { mounted.current = false }
    const t = setInterval(() => load(true), intervalMs)
    return () => { mounted.current = false; clearInterval(t) }
  }, [load, intervalMs])

  return { data, error, loading, reload: load, setData }
}
