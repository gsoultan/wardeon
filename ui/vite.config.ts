// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { writeFileSync } from 'node:fs'
import { defineConfig, type Plugin } from 'vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'
import { VitePWA } from 'vite-plugin-pwa'

// Writes the names of the packages whose code is in the console to the file
// WARDEON_CONSOLE_PARTS names, for the licences that go with it
// (packaging/licences.py).
function parts(): Plugin {
  return {
    name: 'wardeon-parts',
    apply: 'build',
    generateBundle(_, bundle) {
      const file = process.env.WARDEON_CONSOLE_PARTS
      if (file === undefined) return
      const names = new Set<string>()
      for (const out of Object.values(bundle)) {
        if (out.type !== 'chunk') continue
        for (const id of out.moduleIds) {
          // With the way to it, if it is another package's own copy.
          const name = /[\\/]node_modules[\\/]((?:.*[\\/]node_modules[\\/])?(?:@[^\\/]+[\\/])?[^\\/]+)/.exec(id)?.[1]
          if (name !== undefined) names.add(name.replaceAll('\\', '/'))
        }
      }
      writeFileSync(file, [...names].sort().join('\n') + '\n')
    },
  }
}

export default defineConfig({
  plugins: [
    parts(),
    react(),
    tailwindcss(),
    VitePWA({
      registerType: 'prompt',
      includeAssets: ['wardeon.svg'],
      manifest: {
        name: 'Wardeon',
        short_name: 'Wardeon',
        description: 'Self-hosted SIEM console',
        theme_color: '#0E1116',
        background_color: '#0E1116',
        display: 'standalone',
        icons: [
          { src: 'pwa-192.png', sizes: '192x192', type: 'image/png' },
          { src: 'pwa-512.png', sizes: '512x512', type: 'image/png' },
          { src: 'pwa-512.png', sizes: '512x512', type: 'image/png', purpose: 'maskable' },
        ],
      },
      // The service worker caches the app shell (hashed JS, CSS, icons) and
      // nothing else. Events, incidents and search results are evidence: a
      // cached copy could show an analyst stale data as current, or keep it
      // on a shared machine after sign-out. So /api is never cached and never
      // answered with the shell.
      workbox: {
        globPatterns: ['**/*.{js,css,html,svg,png,woff2}'],
        navigateFallback: '/index.html',
        // Hub calls are never served from the cache, and never answered by
        // the app shell: Connect services live under /wardeon.v1.*.
        navigateFallbackDenylist: [/^\/api\//, /^\/healthz$/, /^\/wardeon\./],
        runtimeCaching: [],
        cleanupOutdatedCaches: true,
      },
    }),
  ],
  worker: { format: 'es' },
  build: {
    target: 'es2023',
    rolldownOptions: {
      output: {
        codeSplitting: {
          groups: [
            { name: 'react', test: /node_modules[\\/](react|react-dom|scheduler)[\\/]/ },
            { name: 'mantine', test: /node_modules[\\/]@mantine[\\/]/ },
            { name: 'tanstack', test: /node_modules[\\/]@tanstack[\\/]/ },
            { name: 'connect', test: /node_modules[\\/]@(connectrpc|bufbuild)[\\/]/ },
          ],
        },
      },
    },
  },
  server: {
    proxy: {
      '/api': 'http://127.0.0.1:7880',
      '/healthz': 'http://127.0.0.1:7880',
      '^/wardeon\\.': 'http://127.0.0.1:7880',
    },
  },
})
