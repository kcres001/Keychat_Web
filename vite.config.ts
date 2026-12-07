import { defineConfig } from 'vite';

export default defineConfig({
  // Relative asset paths: the same build works at a domain root and under /<repo>/ on GitHub Pages.
  base: './',
  server: {
    host: '127.0.0.1',
    port: 5173,
    strictPort: true,
    watch: {
      ignored: ['**/rust/**'],
    },
  },
  worker: {
    format: 'es',
  },
  build: {
    target: 'es2022',
  },
});
