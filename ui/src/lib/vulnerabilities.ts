// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// What is known to be wrong with the hosts, in words: how bad it is, what to
// do about it, and what is chosen of it in the address.

import { Code as Status } from '@connectrpc/connect'
import { queryOptions } from '@tanstack/react-query'
import { Severity } from '../gen/wardeon/v1/ingest_pb'
import { VulnerabilityFix, VulnerabilityLevel, VulnerableHostState, type VulnerableHost, type VulnerablePackage } from '../gen/wardeon/v1/vulnerability_pb'
import { count, SEVERITY } from './format'
import { call, vulnerabilities } from './hub'
import { textOf } from './inventory'

/** What the hub knows of vulnerabilities is under this key. */
export const VULNERABILITIES = ['vulnerabilities'] as const

/** Where the list is from and how far the hub is with it. */
export const statusQuery = queryOptions({
  queryKey: [...VULNERABILITIES, 'status'],
  queryFn: ({ signal }) => call(() => vulnerabilities.getVulnerabilityStatus({}, { signal, timeoutMs: 10_000 })),
  refetchInterval: (q) => (q.state.data?.checking ? 2_000 : 60_000),
})

/** How much is wrong with one host. */
export const hostQuery = (name: string) => queryOptions({
  queryKey: [...VULNERABILITIES, 'host', name],
  queryFn: ({ signal }) => call(() => vulnerabilities.listVulnerableHosts({ host: name }, { signal, timeoutMs: 10_000 }), [Status.NotFound, Status.InvalidArgument]),
  refetchInterval: 60_000,
})

export const LEVEL: Record<VulnerabilityLevel, { label: string; color: string }> = {
  [VulnerabilityLevel.UNSPECIFIED]: { label: 'not rated', color: 'gray' },
  [VulnerabilityLevel.LOW]: SEVERITY[Severity.LOW],
  [VulnerabilityLevel.MEDIUM]: SEVERITY[Severity.MEDIUM],
  [VulnerabilityLevel.HIGH]: SEVERITY[Severity.HIGH],
  [VulnerabilityLevel.CRITICAL]: SEVERITY[Severity.CRITICAL],
}

const LEAST = { medium: VulnerabilityLevel.MEDIUM, high: VulnerabilityLevel.HIGH, critical: VulnerabilityLevel.CRITICAL } as const
export type Least = keyof typeof LEAST
export type Only = 'fixable' | 'exploited'

/** What is chosen and looked for, as it stands in the address. */
export interface WeakChoice {
  show?: 'hosts'
  host?: string
  q?: string
  only?: Only
  least?: Least
}

/** The same from any address. */
export function weakChoice(s: Record<string, unknown>): WeakChoice {
  const [host, q] = [textOf(s.host), textOf(s.q)]
  return {
    ...(s.show === 'hosts' && { show: s.show }),
    ...(host !== '' && { host }),
    ...(q !== '' && { q }),
    ...((s.only === 'fixable' || s.only === 'exploited') && { only: s.only }),
    ...(typeof s.least === 'string' && Object.hasOwn(LEAST, s.least) && { least: s.least as Least }),
  }
}

/** The same as the hub is asked for it. */
export function asked({ host = '', q = '', only, least }: WeakChoice) {
  return {
    host,
    filter: q,
    exploited: only === 'exploited',
    fixable: only === 'fixable',
    minLevel: least === undefined ? VulnerabilityLevel.UNSPECIFIED : LEAST[least],
  }
}

/** How likely somebody tries to use it within 30 days. */
export function likely(chance: number): string {
  if (chance === 0) return '—'
  // The hub has it in hundredths of a percent, and 0.29 * 100 is under 29.
  const percent = Math.round(chance * 10_000) / 100
  return percent < 1 ? 'under 1%' : `${Math.floor(percent)}%`
}

/** What removes it from a host. */
export function remedy(p: Pick<VulnerablePackage, 'fix' | 'name' | 'fixedVersion'>): string {
  switch (p.fix) {
    case VulnerabilityFix.UPDATE:
      return `Update ${p.name} to ${p.fixedVersion}`
    case VulnerabilityFix.RESTART:
      return 'Restart the host: the update is installed, but not running yet'
    case VulnerabilityFix.PAID:
      return `Only with paid longer support: ${p.name} ${p.fixedVersion}`
    default:
      return 'There is no fix yet'
  }
}

/** On how many hosts it is, and what can be done there. */
export function spread(hosts: number, fixable: number): string {
  const on = `On ${count(hosts, 'host')}`
  if (fixable === 0) return `${on}, and there is no fix yet.`
  if (hosts === 1) return `${on}, and it can be fixed there.`
  return `${on}, and it can be fixed on ${fixable === hosts ? 'all of them' : fixable.toLocaleString()}.`
}

/** The first of some names, and how many more there are. */
export function first(names: readonly string[], most = 3): string {
  const more = names.length - most
  return more > 0 ? `${names.slice(0, most).join(', ')} and ${more} more` : names.join(', ')
}

/** What is wrong with a host, in a line. */
export function standing(h: Pick<VulnerableHost, 'state' | 'total' | 'exploited' | 'fixable'>): string {
  switch (h.state) {
    case VulnerableHostState.COMPARED: {
      if (h.total === 0) return 'No known vulnerability'
      const some = [h.exploited > 0 && `attackers use ${h.exploited.toLocaleString()}`, h.fixable > 0 && `${h.fixable.toLocaleString()} can be fixed`]
      return [count(h.total, 'vulnerability', 'vulnerabilities'), ...some].filter((t) => t !== false).join(', ')
    }
    case VulnerableHostState.NOT_LISTED:
      return 'The list has nothing about its system'
    default:
      return 'Not compared with the list of vulnerabilities yet'
  }
}
