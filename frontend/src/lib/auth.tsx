import { createContext, useContext, useEffect, useState, type ReactNode } from 'react'
import { auth, type Bootstrap, type User } from './api'

type AuthState = {
  loading: boolean
  user: User | null
  boot: Bootstrap | null
  refresh: () => Promise<void>
  setUser: (u: User | null) => void
  logout: () => Promise<void>
}

const Ctx = createContext<AuthState | null>(null)

export function AuthProvider({ children }: { children: ReactNode }) {
  const [loading, setLoading] = useState(true)
  const [user, setUser] = useState<User | null>(null)
  const [boot, setBoot] = useState<Bootstrap | null>(null)

  const refresh = async () => {
    try {
      const b = await auth.bootstrap()
      setBoot(b)
      setUser(b.user)
    } catch {
      setBoot(null)
      setUser(null)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => { refresh() }, [])

  useEffect(() => {
    const onUnauth = () => setUser(null)
    window.addEventListener('cis:unauthorized', onUnauth)
    return () => window.removeEventListener('cis:unauthorized', onUnauth)
  }, [])

  const logout = async () => {
    try { await auth.logout() } catch { /* ignora */ }
    setUser(null)
  }

  return <Ctx.Provider value={{ loading, user, boot, refresh, setUser, logout }}>{children}</Ctx.Provider>
}

export function useAuth() {
  const ctx = useContext(Ctx)
  if (!ctx) throw new Error('useAuth fora de AuthProvider')
  return ctx
}
