import {defineConfig} from 'vite';
import react from '@vitejs/plugin-react';

// The Python server serves the built app from defender_server/static/app/
// at /static/app/, and answers every page URL (/, /agents/3, ...) with its
// index.html. `npm run dev` proxies the API to a local dashboard on :8640.
export default defineConfig(({command}) => ({
  plugins: [react()],
  base: command === 'build' ? '/static/app/' : '/',
  build: {
    outDir: '../defender_server/static/app',
    emptyOutDir: true,
    // Fonts and icons stay files: the server's CSP has no data: fonts.
    assetsInlineLimit: 0,
    chunkSizeWarningLimit: 2000,
  },
  server: {
    proxy: {
      '/api': 'http://127.0.0.1:8640',
      '/events.csv': 'http://127.0.0.1:8640',
      '/events.ndjson': 'http://127.0.0.1:8640',
    },
  },
}));
