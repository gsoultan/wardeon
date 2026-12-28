// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { createRootRoute, createRoute, createRouter, lazyRouteComponent } from '@tanstack/react-router'
import { Shell } from './routes/Shell'

// Every page is its own chunk; the shell is the only route in the entry.
const root = createRootRoute({ component: Shell })
const overview = createRoute({ getParentRoute: () => root, path: '/', component: lazyRouteComponent(() => import('./routes/Overview')) })
const events = createRoute({ getParentRoute: () => root, path: '/events', component: lazyRouteComponent(() => import('./routes/Events')) })
const search = createRoute({ getParentRoute: () => root, path: '/search', component: lazyRouteComponent(() => import('./routes/Search')) })

export const router = createRouter({ routeTree: root.addChildren([overview, events, search]) })

declare module '@tanstack/react-router' {
  interface Register {
    router: typeof router
  }
}
