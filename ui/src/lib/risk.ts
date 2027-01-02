// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// Which hosts and accounts to look at first, in words. Names are text that an
// attacker may have chosen.

import { RiskKind, type Risk, type RiskReason } from '../gen/wardeon/v1/risk_pb'
import { count, searchFor } from './format'
import { textOf } from './inventory'

/** What the hub says of it is under this key. */
export const RISK = ['risk'] as const

export type Of = 'hosts' | 'accounts'

interface Words {
  kind: RiskKind
  label: string
  one: string
  /** The fields of an event that say whose it is. */
  fields: readonly string[]
}

export const KINDS: Record<Of, Words> = {
  hosts: { kind: RiskKind.HOST, label: 'Hosts', one: 'host', fields: ['host.name', 'agent.name'] },
  accounts: { kind: RiskKind.ACCOUNT, label: 'Accounts', one: 'account', fields: ['user.name', 'user.audit.name'] },
}

/** What is chosen and looked for, as it stands in the address. Hosts unless said otherwise. */
export interface RiskChoice {
  of?: 'accounts'
  q?: string
}

/** The same from any address. */
export function riskChoice(s: Record<string, unknown>): RiskChoice {
  const q = textOf(s.q)
  return { ...(s.of === 'accounts' && { of: s.of }), ...(q !== '' && { q }) }
}

/** Whether an address is about hosts or accounts. */
export function kindOf(text: string): Of | undefined {
  return Object.hasOwn(KINDS, text) ? (text as Of) : undefined
}

/** The search for all events of one. */
export function eventsOf(of: Of, name: string): string {
  return KINDS[of].fields.map((f) => searchFor(f, name)).join(' or ')
}

/** What a reason adds, and from how many alerts. */
export function adds({ points, alerts }: Pick<RiskReason, 'points' | 'alerts'>): string {
  return `${count(points, 'point')} from ${count(alerts, 'alert')}`
}

/** What is not listed of the reasons, or nothing. */
export function unlisted({ moreReasons }: Pick<Risk, 'moreReasons'>): string {
  return moreReasons === 0 ? '' : `and ${count(moreReasons, 'more rule')}`
}
