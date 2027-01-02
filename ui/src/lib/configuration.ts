// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// How the hosts are set up, in words: what a check found, how a host does, and
// what is chosen of it in the address. Settings are text from a host an
// attacker may control.

import { Code as Status } from '@connectrpc/connect'
import { queryOptions } from '@tanstack/react-query'
import { CheckState, type Check, type CheckedHost, type CheckResult, type FoundSetting } from '../gen/wardeon/v1/configuration_pb'
import { count, searchFor } from './format'
import { call, configuration } from './hub'
import { textOf } from './inventory'

/** What the hub knows of how hosts are set up is under this key. */
export const CONFIGURATION = ['configuration'] as const

/** Why nothing is known of a host. */
export const UNTOLD = 'An agent tells how its host is set up within two minutes of its start, unless it is an older version or WARDEON_AGENT_INVENTORY is off there.'

/** How one host does. */
export const checkedQuery = (name: string) => queryOptions({
  queryKey: [...CONFIGURATION, 'host', name],
  queryFn: ({ signal }) => call(() => configuration.listCheckedHosts({ host: name }, { signal, timeoutMs: 10_000 }), [Status.NotFound, Status.InvalidArgument]),
  refetchInterval: 60_000,
})

export const RESULT: Record<CheckState, string> = {
  [CheckState.UNSPECIFIED]: '—',
  [CheckState.PASSED]: 'Passes',
  [CheckState.FAILED]: 'Fails',
  [CheckState.UNKNOWN]: 'Not known',
  [CheckState.NOT_APPLICABLE]: 'Not about this host',
  [CheckState.ACCEPTED]: 'Accepted',
}

const ONLY = { failed: CheckState.FAILED, accepted: CheckState.ACCEPTED, unknown: CheckState.UNKNOWN, passed: CheckState.PASSED } as const
export type Only = keyof typeof ONLY

/** What is chosen and looked for, as it stands in the address. */
export interface CheckChoice {
  show?: 'hosts'
  host?: string
  q?: string
  only?: Only
}

/** The same from any address. */
export function checkChoice(s: Record<string, unknown>): CheckChoice {
  const [host, q] = [textOf(s.host), textOf(s.q)]
  return {
    ...(s.show === 'hosts' && { show: s.show }),
    ...(host !== '' && { host }),
    ...(q !== '' && { q }),
    ...(typeof s.only === 'string' && Object.hasOwn(ONLY, s.only) && { only: s.only as Only }),
  }
}

/** The same as the hub is asked for it. */
export function asked({ host = '', q = '', only }: CheckChoice) {
  return { host, filter: q, state: only === undefined ? CheckState.UNSPECIFIED : ONLY[only] }
}

/** One thing that was looked at, and where it is set. */
export function found(f: Pick<FoundSetting, 'setting' | 'value' | 'unset' | 'file' | 'only' | 'unread'>): string {
  const where = f.file === '' ? '' : ` in ${f.file}`
  if (f.unread) return `${f.setting} could not be read${where}`
  const is = f.unset ? (f.value === '' ? 'is not there' : `is not set, which means ${f.value}`) : `is ${f.value === '' ? 'empty' : f.value}`
  return `${f.setting} ${is}${f.only === '' ? '' : ` for ${f.only}`}${where}`
}

/** What was found on a host, a line each. */
export function lines({ found: all, more }: Pick<CheckResult, 'found' | 'more'>): string[] {
  return [...all.map(found), ...(more > 0 ? [`and ${more.toLocaleString()} more`] : [])]
}

/** What else there is to say of how many hosts pass. */
export function others(c: Pick<Check, 'passed' | 'unknown' | 'accepted'>): string {
  const all = [c.passed > 0 && `passes on ${c.passed.toLocaleString()}`, c.accepted > 0 && `accepted on ${c.accepted.toLocaleString()}`, c.unknown > 0 && `not known on ${c.unknown.toLocaleString()}`]
  return all.filter((t) => t !== false).join(', ')
}

/** On how many hosts it fails. A dash if no host was checked for it, which is not the same as none. */
export function failing(c: Pick<Check, 'passed' | 'failed' | 'unknown' | 'accepted'>): string {
  return c.failed + c.passed + c.unknown + c.accepted === 0 ? '—' : c.failed.toLocaleString()
}

/** On how many hosts it fails, and how the others do. */
export function spread(c: Pick<Check, 'passed' | 'failed' | 'unknown' | 'accepted'>): string {
  const rest = others(c)
  if (c.failed + c.passed + c.unknown + c.accepted === 0) return 'It is about none of the hosts there are.'
  if (c.failed === 0) return `It fails on no host: ${rest}.`
  return `It fails on ${count(c.failed, 'host')}${rest === '' ? '' : `, ${rest}`}.`
}

/** How many of the checks that are about a host it passes. */
export function score(h: Pick<CheckedHost, 'passed' | 'failed'>): string {
  const all = h.passed + h.failed
  return all === 0 ? '—' : `${h.passed.toLocaleString()} of ${all.toLocaleString()}`
}

/** How a host does, in a line. What is not known or accepted is not called passed. */
export function standing(h: Pick<CheckedHost, 'toldUnixNanos' | 'passed' | 'failed' | 'critical' | 'high' | 'unknown' | 'accepted'>): string {
  if (h.toldUnixNanos === 0n) return 'Its agent has not told how it is set up'
  if (h.failed + h.passed + h.unknown + h.accepted === 0) return 'No check is about it'
  const first = h.failed === 0 ? 'No check fails' : `${count(h.failed, 'check')} ${h.failed === 1 ? 'fails' : 'fail'}`
  const some = [h.critical > 0 && `${h.critical.toLocaleString()} critical`, h.high > 0 && `${h.high.toLocaleString()} high`, h.accepted > 0 && `${h.accepted.toLocaleString()} accepted`, h.unknown > 0 && `${h.unknown.toLocaleString()} not known`]
  return [first, ...some].filter((t) => t !== false).join(', ')
}

/** The search for how a host got worse and better. */
export function changesOn(host: string): string {
  return `source = "wardeon.configuration" and ${searchFor('host.name', host)}`
}
