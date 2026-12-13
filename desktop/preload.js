// Preload mínimo: expõe apenas metadados da versão do app ao renderer, com isolamento.
const { contextBridge, ipcRenderer } = require('electron')
contextBridge.exposeInMainWorld('cisDesktop', {
  version: () => ipcRenderer.invoke('cis:version'),
  platform: process.platform,
})
