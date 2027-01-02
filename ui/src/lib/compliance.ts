// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// What Wardeon sees of what laws and standards ask for, in words. Nothing here
// says that somebody complies: each asks for more than a program sees.

import { Holding, type CheckEvidence, type Framework, type Requirement, type RuleEvidence } from '../gen/wardeon/v1/compliance_pb'
import { count } from './format'
import { textOf } from './inventory'

/** What the hub says of it is under this key. */
export const COMPLIANCE = ['compliance'] as const

export const HOLDING: Record<Holding, { label: string; color: string }> = {
  [Holding.UNSPECIFIED]: { label: 'not known', color: 'gray' },
  [Holding.FAILS]: { label: 'fails', color: 'red' },
  [Holding.UNKNOWN]: { label: 'not known', color: 'gray' },
  [Holding.HOLDS]: { label: 'holds', color: 'teal' },
}

const ONLY = { fails: Holding.FAILS, unknown: Holding.UNKNOWN, holds: Holding.HOLDS } as const
export type Only = keyof typeof ONLY

/** What is chosen and looked for, as it stands in the address. */
export interface FrameworkChoice {
  q?: string
  only?: Only
}

/** The same from any address. */
export function frameworkChoice(s: Record<string, unknown>): FrameworkChoice {
  const q = textOf(s.q)
  return {
    ...(q !== '' && { q }),
    ...(typeof s.only === 'string' && Object.hasOwn(ONLY, s.only) && { only: s.only as Only }),
  }
}

/** Those that are so, in the order of the framework, by what they are about. */
export function areas(all: readonly Requirement[], only?: Only): { name: string; all: Requirement[] }[] {
  const found = new Map<string, Requirement[]>()
  for (const r of all) {
    if (only !== undefined && r.state !== ONLY[only]) continue
    const same = found.get(r.area)
    if (same === undefined) found.set(r.area, [r])
    else same.push(r)
  }
  return [...found].map(([name, all]) => ({ name, all }))
}

/** How many requirements are how. */
export function standing({ fails, unknown, holds }: Pick<Framework, 'fails' | 'unknown' | 'holds'>): string {
  const all = fails + unknown + holds
  const some = [fails > 0 && `${fails.toLocaleString()} ${fails === 1 ? 'fails' : 'fail'}`, unknown > 0 && `${unknown.toLocaleString()} ${unknown === 1 ? 'is' : 'are'} not known`, holds > 0 && `${holds.toLocaleString()} ${holds === 1 ? 'holds' : 'hold'}`]
  return `Of ${count(all, 'requirement')} that Wardeon can see something of, ${some.filter((t) => t !== false).join(', ')}.`
}

/** How the hosts do that do not fail a check. */
export function hosts({ passed, unknown, accepted }: Pick<CheckEvidence, 'passed' | 'unknown' | 'accepted'>): string {
  const some = [unknown > 0 && `not known on ${count(unknown, 'host')}`, accepted > 0 && `accepted on ${count(accepted, 'host')}`, passed > 0 && `passes on ${count(passed, 'host')}`]
  return some.filter((t) => t !== false).join(', ')
}

/** The checks that somebody has to look at, those that every host passes, and those that are about no host. */
export function sorted(checks: readonly CheckEvidence[]): { open: CheckEvidence[]; good: CheckEvidence[]; none: CheckEvidence[] } {
  const open = checks.filter((c) => c.failed + c.unknown + c.accepted > 0)
  const good = checks.filter((c) => c.passed > 0 && !open.includes(c))
  return { open, good, none: checks.filter((c) => c.passed === 0 && !open.includes(c)) }
}

/** The names of checks, as many as somebody reads. */
export function named(checks: readonly CheckEvidence[], most = 8): string {
  const names = checks.slice(0, most).map((c) => c.title).join('; ')
  return checks.length > most ? `${names}; and ${(checks.length - most).toLocaleString()} more` : names
}

/** Which rules look for what is against a requirement. */
export function watched({ running, idle }: Pick<RuleEvidence, 'running' | 'idle'>): string {
  const off = idle === 0 ? '' : `, ${idle.toLocaleString()} ${idle === 1 ? 'does' : 'do'} not run`
  if (running === 0) return idle === 0 ? 'No rule looks for this' : 'No rule that looks for this runs'
  return `${count(running, 'rule')} ${running === 1 ? 'looks' : 'look'} for this${off}`
}
