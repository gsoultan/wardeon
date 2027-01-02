// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { createRootRoute, createRoute, createRouter, lazyRouteComponent } from '@tanstack/react-router'
import { techniqueOf } from './lib/attack'
import { levelOf } from './lib/work'
import { frameworkChoice } from './lib/compliance'
import { checkChoice } from './lib/configuration'
import { choice, textOf } from './lib/inventory'
import { riskChoice } from './lib/risk'
import { weakChoice } from './lib/vulnerabilities'
import { Shell } from './routes/Shell'

// Every page is its own chunk; the shell is the only route in the entry.
const root = createRootRoute({ component: Shell })
const overview = createRoute({ getParentRoute: () => root, path: '/', component: lazyRouteComponent(() => import('./routes/Overview')) })
const alerts = createRoute({ getParentRoute: () => root, path: '/alerts', validateSearch: (s: Record<string, unknown>) => ({ ...techniqueOf(s.technique), ...levelOf(s.level) }), component: lazyRouteComponent(() => import('./routes/Alerts')) })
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
const boards = createRoute({ getParentRoute: () => root, path: '/dashboards', component: lazyRouteComponent(() => import('./routes/Dashboards')) })
const board = createRoute({ getParentRoute: () => root, path: '/dashboards/$id', component: lazyRouteComponent(() => import('./routes/DashboardDetail')) })
const boardChange = createRoute({ getParentRoute: () => root, path: '/dashboards/$id/change', component: lazyRouteComponent(() => import('./routes/DashboardEdit')) })
const boardNew = createRoute({
  getParentRoute: () => root,
  path: '/dashboards/new',
  // The dashboard it begins as a copy of.
  validateSearch: (s: Record<string, unknown>): { from?: string } => (typeof s.from === 'object' || s.from === undefined ? {} : { from: String(s.from) }),
  component: lazyRouteComponent(() => import('./routes/DashboardNew')),
})
const reports = createRoute({ getParentRoute: () => root, path: '/reports', component: lazyRouteComponent(() => import('./routes/Reports')) })
const files = createRoute({ getParentRoute: () => root, path: '/files', component: lazyRouteComponent(() => import('./routes/Files')) })
const inventory = createRoute({ getParentRoute: () => root, path: '/inventory', validateSearch: choice, component: lazyRouteComponent(() => import('./routes/Inventory')) })
const host = createRoute({ getParentRoute: () => root, path: '/inventory/$host', validateSearch: choice, component: lazyRouteComponent(() => import('./routes/HostDetail')) })
const weak = createRoute({ getParentRoute: () => root, path: '/vulnerabilities', validateSearch: weakChoice, component: lazyRouteComponent(() => import('./routes/Vulnerabilities')) })
const weakness = createRoute({ getParentRoute: () => root, path: '/vulnerabilities/$cve', component: lazyRouteComponent(() => import('./routes/VulnerabilityDetail')) })
const checks = createRoute({ getParentRoute: () => root, path: '/configuration', validateSearch: checkChoice, component: lazyRouteComponent(() => import('./routes/Configuration')) })
const check = createRoute({ getParentRoute: () => root, path: '/configuration/$check', component: lazyRouteComponent(() => import('./routes/ConfigurationDetail')) })
const frameworks = createRoute({ getParentRoute: () => root, path: '/compliance', validateSearch: frameworkChoice, component: lazyRouteComponent(() => import('./routes/Compliance')) })
const framework = createRoute({ getParentRoute: () => root, path: '/compliance/$id', validateSearch: frameworkChoice, component: lazyRouteComponent(() => import('./routes/ComplianceDetail')) })
const risks = createRoute({ getParentRoute: () => root, path: '/risk', validateSearch: riskChoice, component: lazyRouteComponent(() => import('./routes/Risk')) })
const risk = createRoute({ getParentRoute: () => root, path: '/risk/$of/$name', component: lazyRouteComponent(() => import('./routes/RiskDetail')) })
const responses = createRoute({ getParentRoute: () => root, path: '/responses', component: lazyRouteComponent(() => import('./routes/Responses')) })
const agents = createRoute({ getParentRoute: () => root, path: '/agents', component: lazyRouteComponent(() => import('./routes/Agents')) })
const clouds = createRoute({ getParentRoute: () => root, path: '/clouds', component: lazyRouteComponent(() => import('./routes/Clouds')) })
const devices = createRoute({ getParentRoute: () => root, path: '/devices', component: lazyRouteComponent(() => import('./routes/Devices')) })
const rules = createRoute({
  getParentRoute: () => root,
  path: '/rules',
  validateSearch: (s: Record<string, unknown>): { q?: string } => (textOf(s.q) === '' ? {} : { q: textOf(s.q) }),
  component: lazyRouteComponent(() => import('./routes/Rules')),
})
const rule = createRoute({ getParentRoute: () => root, path: '/rules/$id', component: lazyRouteComponent(() => import('./routes/RuleDetail')) })
const ruleChange = createRoute({ getParentRoute: () => root, path: '/rules/$id/change', component: lazyRouteComponent(() => import('./routes/RuleEdit')) })
const ruleNew = createRoute({
  getParentRoute: () => root,
  path: '/rules/new',
  // The rule it begins as a copy of.
  validateSearch: (s: Record<string, unknown>): { from?: string } => (typeof s.from === 'object' || s.from === undefined ? {} : { from: String(s.from) }),
  component: lazyRouteComponent(() => import('./routes/RuleNew')),
})
const attack = createRoute({ getParentRoute: () => root, path: '/attack', validateSearch: (s: Record<string, unknown>) => techniqueOf(s.technique), component: lazyRouteComponent(() => import('./routes/Attack')) })
const threats = createRoute({ getParentRoute: () => root, path: '/threats', component: lazyRouteComponent(() => import('./routes/ThreatLists')) })
const playbooks = createRoute({ getParentRoute: () => root, path: '/playbooks', component: lazyRouteComponent(() => import('./routes/Playbooks')) })
const exceptions = createRoute({ getParentRoute: () => root, path: '/exceptions', component: lazyRouteComponent(() => import('./routes/Exceptions')) })
const notifications = createRoute({ getParentRoute: () => root, path: '/notifications', component: lazyRouteComponent(() => import('./routes/Notifications')) })
const updates = createRoute({ getParentRoute: () => root, path: '/updates', component: lazyRouteComponent(() => import('./routes/Updates')) })

export const router = createRouter({ routeTree: root.addChildren([overview, alerts, alert, incidents, incident, events, search, boards, board, boardChange, boardNew, reports, files, inventory, host, weak, weakness, checks, check, frameworks, framework, risks, risk, responses, agents, devices, clouds, rules, rule, ruleChange, ruleNew, attack, threats, playbooks, exceptions, notifications, updates]) })

declare module '@tanstack/react-router' {
  interface Register {
    router: typeof router
  }
}
