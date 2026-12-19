import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import { fileURLToPath } from 'node:url';
import { resolve } from 'node:path';
import { readFileSync } from 'node:fs';

const dashboardDir = fileURLToPath(new URL('.', import.meta.url));

export default defineConfig({
  plugins: [react(), {
    name: 'inter-license',
    generateBundle() {
      this.emitFile({ type: 'asset', fileName: 'assets/inter-LICENSE.txt',
        source: readFileSync(resolve(dashboardDir, 'node_modules/@fontsource-variable/inter/LICENSE')) });
    },
  }],
  base: '/',
  server: {
    proxy: {
      '/v1': { target: 'http://127.0.0.1:8080', changeOrigin: true },
    },
  },
  build: {
    outDir: resolve(dashboardDir, '../gateway/internal/dashboard/dist'),
    emptyOutDir: true,
  },
});
