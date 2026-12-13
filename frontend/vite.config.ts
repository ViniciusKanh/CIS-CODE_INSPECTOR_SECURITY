import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'
import { fileURLToPath } from 'node:url'

// Em desenvolvimento, a API FastAPI roda em 127.0.0.1:8000 e é acessada via proxy.
export default defineConfig({
  plugins: [react(), tailwindcss()],
  // Acesso direto aos módulos ESM do Monaco (para a build enxuta em src/components/monaco-lite.js).
  resolve: { alias: { 'monaco-esm': fileURLToPath(new URL('./node_modules/monaco-editor/esm/vs', import.meta.url)) } },
  server: {
    host: '127.0.0.1',
    port: 5173,
    proxy: { '/api': { target: 'http://127.0.0.1:8000', changeOrigin: false } },
  },
  build: { outDir: 'dist', emptyOutDir: true, chunkSizeWarningLimit: 4000, sourcemap: false },
})
