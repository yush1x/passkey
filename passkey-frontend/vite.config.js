import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'

const backend = 'http://localhost:8080'
const proxy = {
  '/api': backend,
  '/webauthn': backend,
  '/login/webauthn': backend,
  '/logout': backend,
}

export default defineConfig({
  plugins: [vue()],
  server: { host: 'localhost', port: 5173, strictPort: true, proxy },
  preview: { host: 'localhost', port: 5173, strictPort: true, proxy },
})
