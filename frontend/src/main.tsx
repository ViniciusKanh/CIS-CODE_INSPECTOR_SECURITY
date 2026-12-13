import { StrictMode, Suspense, lazy, useState } from 'react'
import { createRoot } from 'react-dom/client'
import { BrowserRouter, Route, Routes } from 'react-router-dom'
import './index.css'
import { Layout } from './components/Layout'
import { Loading } from './components/ui'
import { getWorkspace, setWorkspace, type Workspace } from './lib/api'
import { AuthProvider, useAuth } from './lib/auth'
import Login from './pages/Login'
import Profile from './pages/Profile'
import Admin from './pages/Admin'
import CommandCenter from './pages/CommandCenter'
import Projects, { ProjectDetail } from './pages/Projects'
import NewScan from './pages/NewScan'
import LiveInspection from './pages/LiveInspection'
import Vulnerabilities from './pages/Vulnerabilities'
import Dependencies from './pages/Dependencies'
import Secrets from './pages/Secrets'
import Copilot from './pages/Copilot'
import Remediation from './pages/Remediation'
import Reports from './pages/Reports'
import History from './pages/History'
import Automation from './pages/Automation'
import SettingsPage from './pages/Settings'
import NotFound from './pages/NotFound'

// Páginas pesadas (Monaco / React Flow) carregadas sob demanda.
const Investigation = lazy(() => import('./pages/Investigation'))
const CodeExplorer = lazy(() => import('./pages/CodeExplorer'))
const AttackSurface = lazy(() => import('./pages/AttackSurface'))
const Architecture = lazy(() => import('./pages/Architecture'))
const Agents = lazy(() => import('./pages/Agents'))
const Threat = lazy(() => import('./pages/Threat'))

function Shell() {
  const [ws, setWs] = useState<Workspace>(getWorkspace())
  const change = (w: Workspace) => { setWorkspace(w); setWs(w) }
  const { loading, user, boot } = useAuth()

  if (loading) {
    return <div className="grid min-h-screen place-items-center"><Loading label="Verificando sessão…" /></div>
  }
  // Autenticação exigida pelo backend e sem sessão → tela de login.
  if (boot?.require_auth && !user) {
    return <Login />
  }
  return (
    <Layout ws={ws} onWorkspace={change}>
      <Suspense fallback={<Loading />}>
        <Routes key={ws}>
          <Route path="/" element={<CommandCenter ws={ws} />} />
          <Route path="/projects" element={<Projects />} />
          <Route path="/projects/:id" element={<ProjectDetail />} />
          <Route path="/scan/new" element={<NewScan ws={ws} />} />
          <Route path="/live" element={<LiveInspection />} />
          <Route path="/live/:id" element={<LiveInspection />} />
          <Route path="/agents" element={<Agents />} />
          <Route path="/vulnerabilities" element={<Vulnerabilities />} />
          <Route path="/audits/:aid/findings/:fid" element={<Investigation />} />
          <Route path="/code" element={<CodeExplorer />} />
          <Route path="/attack-surface" element={<AttackSurface />} />
          <Route path="/threat" element={<Threat />} />
          <Route path="/dependencies" element={<Dependencies />} />
          <Route path="/secrets" element={<Secrets />} />
          <Route path="/architecture" element={<Architecture />} />
          <Route path="/copilot" element={<Copilot />} />
          <Route path="/remediation" element={<Remediation />} />
          <Route path="/reports" element={<Reports />} />
          <Route path="/history" element={<History />} />
          <Route path="/automation" element={<Automation />} />
          <Route path="/profile" element={<Profile />} />
          <Route path="/admin" element={<Admin />} />
          <Route path="/settings" element={<SettingsPage />} />
          <Route path="*" element={<NotFound />} />
        </Routes>
      </Suspense>
    </Layout>
  )
}

function App() {
  return (
    <BrowserRouter>
      <AuthProvider>
        <Shell />
      </AuthProvider>
    </BrowserRouter>
  )
}

createRoot(document.getElementById('root')!).render(<StrictMode><App /></StrictMode>)
