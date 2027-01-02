// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { createRootRoute, createRoute, createRouter, lazyRouteComponent } from '@tanstack/react-router'
import { checkChoice } from './lib/configuration'
import { choice } from './lib/inventory'
import { weakChoice } from './lib/vulnerabilities'
import { Shell } from './routes/Shell'

// Every page is its own chunk; the shell is the only route in the entry.
const root = createRootRoute({ component: Shell })
const overview = createRoute({ getParentRoute: () => root, path: '/', component: lazyRouteComponent(() => import('./routes/Overview')) })
const alerts = createRoute({ getParentRoute: () => root, path: '/alerts', component: lazyRouteComponent(() => import('./routes/Alerts')) })
const alert = createRoute({ getParentRoute: () => root, path: '/alerts/$id', component: lazyRouteComponent(() => import('./routes/AlertDetail')) })
const incidents = createRoute({ getParentRoute: () => root, path: '/incidents', component: lazyRouteComponent(() => import('./routes/Incidents')) })
const incident = createRoute({ getParentRoute: () => root, path: '/incidents/$id', component: lazyRouteComponent(() => import('./routes/IncidentDetail')) })
const events = createRoute({ getParentRoute: () => root, path: '/events', component: lazyRouteComponent(() => import('./routes/Events')) })
const search = createRoute({
  getParentRoute: () => root,
  path: '/search',
  // The router reads ?q=500 as a number; a query is text whatever it says.
  validateSearch: (s: Record<string, unknown>): { q?: string } =>
    s.q === undefined || typeof s.q === 'object' ? {} : { q: String(s.q) },
  component: lazyRouteComponent(() => import('./routes/Search')),
})
const files = createRoute({ getParentRoute: () => root, path: '/files', component: lazyRouteComponent(() => import('./routes/Files')) })
const inventory = createRoute({ getParentRoute: () => root, path: '/inventory', validateSearch: choice, component: lazyRouteComponent(() => import('./routes/Inventory')) })
const host = createRoute({ getParentRoute: () => root, path: '/inventory/$host', validateSearch: choice, component: lazyRouteComponent(() => import('./routes/HostDetail')) })
const weak = createRoute({ getParentRoute: () => root, path: '/vulnerabilities', validateSearch: weakChoice, component: lazyRouteComponent(() => import('./routes/Vulnerabilities')) })
const weakness = createRoute({ getParentRoute: () => root, path: '/vulnerabilities/$cve', component: lazyRouteComponent(() => import('./routes/VulnerabilityDetail')) })
const checks = createRoute({ getParentRoute: () => root, path: '/configuration', validateSearch: checkChoice, component: lazyRouteComponent(() => import('./routes/Configuration')) })
const check = createRoute({ getParentRoute: () => root, path: '/configuration/$check', component: lazyRouteComponent(() => import('./routes/ConfigurationDetail')) })
const responses = createRoute({ getParentRoute: () => root, path: '/responses', component: lazyRouteComponent(() => import('./routes/Responses')) })
const agents = createRoute({ getParentRoute: () => root, path: '/agents', component: lazyRouteComponent(() => import('./routes/Agents')) })
const devices = createRoute({ getParentRoute: () => root, path: '/devices', component: lazyRouteComponent(() => import('./routes/Devices')) })
const rules = createRoute({ getParentRoute: () => root, path: '/rules', component: lazyRouteComponent(() => import('./routes/Rules')) })
const threats = createRoute({ getParentRoute: () => root, path: '/threats', component: lazyRouteComponent(() => import('./routes/ThreatLists')) })
const playbooks = createRoute({ getParentRoute: () => root, path: '/playbooks', component: lazyRouteComponent(() => import('./routes/Playbooks')) })
const exceptions = createRoute({ getParentRoute: () => root, path: '/exceptions', component: lazyRouteComponent(() => import('./routes/Exceptions')) })
const notifications = createRoute({ getParentRoute: () => root, path: '/notifications', component: lazyRouteComponent(() => import('./routes/Notifications')) })
const updates = createRoute({ getParentRoute: () => root, path: '/updates', component: lazyRouteComponent(() => import('./routes/Updates')) })

export const router = createRouter({ routeTree: root.addChildren([overview, alerts, alert, incidents, incident, events, search, files, inventory, host, weak, weakness, checks, check, responses, agents, devices, rules, threats, playbooks, exceptions, notifications, updates]) })

declare module '@tanstack/react-router' {
  interface Register {
    router: typeof router
  }
}
