import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'
import { viteSingleFile } from 'vite-plugin-singlefile'

// `VITE_STATIC=1 vite build --outDir dist-static` -> one self-contained HTML (hosted demo).
const isStatic = process.env.VITE_STATIC === '1'

export default defineConfig({
  plugins: isStatic ? [react(), viteSingleFile()] : [react()],
  server: { proxy: { '/api': 'http://localhost:8000' } },
})
