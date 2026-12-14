// Processo principal do CIS Desktop (Electron).
// Inicia o backend Python embutido (cis-backend), aguarda o /api/health e abre a janela
// apontando para http://127.0.0.1:<porta>. Auto-atualização via GitHub Releases.
const { app, BrowserWindow, dialog, shell } = require('electron')
const { spawn } = require('node:child_process')
const path = require('node:path')
const fs = require('node:fs')
const net = require('node:net')
const http = require('node:http')
const { autoUpdater } = require('electron-updater')

let backend = null
let win = null
let PORT = 8765
let backendLog = null

function resourcesPath() {
  // Em dev: ../ (raiz do repo). Empacotado: process.resourcesPath.
  return app.isPackaged ? process.resourcesPath : path.join(__dirname, '..')
}

function backendBinary() {
  const base = resourcesPath()
  const name = process.platform === 'win32' ? 'cis-backend.exe' : 'cis-backend'
  // Empacotado: resources/backend/cis-backend/. Dev: espera um build local.
  const packaged = path.join(base, 'backend', 'cis-backend', name)
  if (fs.existsSync(packaged)) return packaged
  const devBuild = path.join(base, 'backend', 'dist', 'cis-backend', name)
  return fs.existsSync(devBuild) ? devBuild : null
}

function frontendDist() {
  const base = resourcesPath()
  const packaged = path.join(base, 'frontend', 'dist')
  if (fs.existsSync(path.join(packaged, 'index.html'))) return packaged
  return path.join(base, 'frontend', 'dist')
}

function pickPort() {
  return new Promise((resolve) => {
    const srv = net.createServer()
    srv.listen(0, '127.0.0.1', () => {
      const p = srv.address().port
      srv.close(() => resolve(p))
    })
  })
}

function waitHealth(timeoutMs = 60000) {
  const start = Date.now()
  return new Promise((resolve, reject) => {
    const tick = () => {
      const req = http.get({ host: '127.0.0.1', port: PORT, path: '/api/health', timeout: 1500 }, (res) => {
        res.resume()
        if (res.statusCode === 200) return resolve()
        retry()
      })
      req.on('error', retry)
      req.on('timeout', () => { req.destroy(); retry() })
    }
    const retry = () => {
      if (Date.now() - start > timeoutMs) return reject(new Error('backend timeout'))
      setTimeout(tick, 400)
    }
    tick()
  })
}

async function startBackend() {
  const bin = backendBinary()
  if (!bin) {
    dialog.showErrorBox('CIS', 'Backend não encontrado. Rode o build do backend (PyInstaller) antes de empacotar.')
    app.quit()
    return
  }
  PORT = await pickPort()
  const dataDir = path.join(app.getPath('userData'), 'data')
  fs.mkdirSync(dataDir, { recursive: true })
  const env = {
    ...process.env,
    CIS_PORT: String(PORT),
    CIS_HOST: '127.0.0.1',
    CIS_DATA_DIR: dataDir,
    CIS_FRONTEND_DIST: frontendDist(),
    CIS_COOKIE_SECURE: '0',
    CIS_ALLOWED_HOSTS: `127.0.0.1,localhost,127.0.0.1:${PORT}`,
    CIS_ALLOW_SELF_REGISTER: '0',
    // Worker inline (em thread), sem multiprocessing — evita o .exe empacotado se re-executar.
    CIS_WORKER_MODE: 'inline',
  }
  // Grava o stdout/stderr do backend num log, para diagnóstico.
  backendLog = path.join(app.getPath('userData'), 'backend.log')
  let out = 'ignore'
  try { out = fs.openSync(backendLog, 'w') } catch (e) { out = 'ignore' }
  backend = spawn(bin, [], { env, stdio: ['ignore', out, out], windowsHide: true })
  backend.on('exit', (code) => {
    if (code && win) dialog.showErrorBox('CIS', `O backend encerrou inesperadamente (código ${code}).`)
  })
  await waitHealth()
}

function createWindow() {
  win = new BrowserWindow({
    width: 1440, height: 920, minWidth: 1024, minHeight: 680,
    backgroundColor: '#0B1322', show: false,
    title: 'CIS — Code Inspector Security',
    webPreferences: { contextIsolation: true, nodeIntegration: false, preload: path.join(__dirname, 'preload.js') },
  })
  win.removeMenu()
  win.once('ready-to-show', () => win.show())
  // Links externos abrem no navegador do sistema.
  win.webContents.setWindowOpenHandler(({ url }) => { shell.openExternal(url); return { action: 'deny' } })
  win.loadURL(`http://127.0.0.1:${PORT}/`)
}

function setupUpdates() {
  if (!app.isPackaged) return
  autoUpdater.autoDownload = true
  autoUpdater.on('update-downloaded', async () => {
    const { response } = await dialog.showMessageBox(win, {
      type: 'info', buttons: ['Reiniciar agora', 'Depois'], defaultId: 0,
      title: 'Atualização disponível',
      message: 'Uma nova versão do CIS foi baixada. Reiniciar para aplicar?',
    })
    if (response === 0) autoUpdater.quitAndInstall()
  })
  autoUpdater.checkForUpdatesAndNotify().catch(() => {})
  setInterval(() => autoUpdater.checkForUpdates().catch(() => {}), 6 * 60 * 60 * 1000)
}

app.whenReady().then(async () => {
  try {
    await startBackend()
    createWindow()
    setupUpdates()
  } catch (e) {
    let tail = ''
    try { tail = fs.readFileSync(backendLog, 'utf8').slice(-2000) } catch (_) { /* noop */ }
    dialog.showErrorBox('CIS', 'Falha ao iniciar o backend: ' + (e && e.message)
      + (tail ? '\n\n--- log do backend ---\n' + tail : '')
      + (backendLog ? '\n\nLog completo: ' + backendLog : ''))
    app.quit()
  }
  app.on('activate', () => { if (BrowserWindow.getAllWindows().length === 0) createWindow() })
})

app.on('window-all-closed', () => app.quit())
app.on('quit', () => { if (backend) try { backend.kill() } catch (e) { /* noop */ } })
