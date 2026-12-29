import adapter from '@sveltejs/adapter-static';
import { sveltekit } from '@sveltejs/kit/vite';
import { svelteTesting } from '@testing-library/svelte/vite';
import { defineConfig } from 'vitest/config';
import { connectSrc } from './csp.ts';
import { rdpPlugin } from './rdp-plugin.ts';

// The Go server, started by `make dev`.
const api = 'http://127.0.0.1:8443';

export default defineConfig({
  plugins: [
    rdpPlugin(),
    sveltekit({
      // The root page is prerendered to index.html; every other path falls
      // back to 200.html and is routed in the browser.
      adapter: adapter({ pages: 'build', fallback: '200.html', strict: true }),
      // The default is the time of the build, which would tell anyone who
      // asks for version.json which release this is (T183).
      version: { name: 'lumarack' },
      // Absolute asset paths, so the fallback page works at any depth.
      paths: { relative: false },
      // Hashes for SvelteKit's inline bootstrap script go into a meta CSP, so
      // no 'unsafe-inline' is needed. frame-ancestors is sent as a header by
      // the Go server because a meta CSP cannot carry it.
      csp: {
        mode: 'hash',
        directives: {
          'default-src': ['self'],
          // Compiled modules, for the Remote Desktop viewer (T229); never
          // 'unsafe-eval', which would let text become script.
          'script-src': ['self', 'wasm-unsafe-eval'],
          'style-src': ['self'],
          'img-src': ['self'],
          'font-src': ['self'],
          'connect-src': connectSrc(process.env),
          'object-src': ['none'],
          'base-uri': ['self'],
          'form-action': ['self'],
        },
      },
    }),
    svelteTesting(),
  ],
  build: {
    // Emit every asset as a file: data: URIs would need a wider CSP.
    assetsInlineLimit: 0,
  },
  server: {
    fs: {
      // Only the design system and logos outside web/; never the repo root,
      // which holds the local database in data/ during `make dev`.
      allow: ['.', '../design', '../assets'],
      deny: ['.env', '.env.*', '*.{crt,pem,key}', '**/*.db*', '**/data/**', '**/.git/**'],
    },
    proxy: { '/api': api, '/healthz': api },
  },
  test: {
    environment: 'jsdom',
    include: ['src/**/*.test.ts', 'csp.test.ts', 'rdp-plugin.test.ts'],
    setupFiles: ['./vitest-setup.ts'],
  },
});
