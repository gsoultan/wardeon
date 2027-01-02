// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// What the hub has hosts do by itself: what the form of a playbook holds,
// what the hub takes, and how the console words one.

import { create } from '@bufbuild/protobuf'
import { PlaybookSchema, PlaybookScope, type Playbook, type PlaybookStatus, type Trial, type TryPlaybookResponse } from '../gen/wardeon/v1/playbook_pb'
import { ActionKind } from '../gen/wardeon/v1/response_pb'
import { count } from './format'
import { KIND_NAMES, KINDS, length, LENGTHS, type Kind } from './responses'

/** The hub's own limits. */
export const MAX_PLAYBOOKS = 50
export const MAX_NAME = 60
export const MAX_RULES = 50
export const MAX_PER_HOUR = 200
export const MAX_KEEP = 50

/** What the form holds. */
export interface Values {
  name: string
  kind: Kind
  rules: string[]
  isEverywhere: boolean
  minutes: string
  asks: boolean
  most: string
  /** With commas between them. */
  keep: string
}

/** What is done by itself, to the one thing that an alert is about. */
export const DOES: Record<Kind, { label: string; description: string }> = {
  block: { label: 'Block the address', description: 'The one that the alert is about. Nothing comes from it and nothing goes to it.' },
  lock: { label: 'Lock the account', description: 'The one that the alert is about. Nobody can sign in to it, and who is signed in is put out.' },
  isolate: { label: 'Cut the host off', description: 'It reaches the hub and nobody else. What it serves is down.' },
}

function kindOf(kind: ActionKind | undefined): Kind {
  return KIND_NAMES.find((k) => KINDS[k].kind === kind) ?? 'block'
}

/** The form for `p`, or for a new one, which asks first until somebody trusts it. */
export function valuesOf(p: Playbook | undefined): Values {
  return {
    name: p?.name ?? '',
    kind: kindOf(p?.kind),
    rules: p?.ruleIds ?? [],
    isEverywhere: p?.scope === PlaybookScope.EVERY_HOST,
    minutes: String(p?.minutes ?? 1440),
    asks: p?.asks ?? true,
    most: String(p?.mostPerHour ?? 20),
    keep: p?.keep.join(', ') ?? '',
  }
}

/** How long it can be for, with `minutes` among them if the form would not offer it. */
export function lengths(minutes: string): { value: string; label: string }[] {
  return LENGTHS.some((l) => l.value === minutes) ? LENGTHS : [...LENGTHS, { value: minutes, label: length(Number(minutes)) }]
}

/** Those of `held` that can be followed. */
export function followed(held: readonly string[], triggers: readonly { ruleId: string }[]): string[] {
  const ids = new Set(triggers.map((t) => t.ruleId))
  return held.filter((id) => ids.has(id))
}

function parts(text: string): string[] {
  return text.split(',').map((t) => t.trim()).filter((t) => t !== '')
}

/** What is wrong with the form, by field; the hub says what else is. */
export function problems(v: Values): Partial<Record<keyof Values, string>> {
  const p: Partial<Record<keyof Values, string>> = {}
  if (v.name.trim() === '') p.name = 'Type a name for it.'
  if (v.rules.length === 0) p.rules = 'Choose a rule.'
  if (v.rules.length > MAX_RULES) p.rules = `At most ${MAX_RULES}.`
  if (!/^[1-9]\d{0,3}$/.test(v.most.trim()) || Number(v.most) > MAX_PER_HOUR) p.most = `From 1 to ${MAX_PER_HOUR}.`
  if (parts(v.keep).length > MAX_KEEP) p.keep = `At most ${MAX_KEEP}.`
  return p
}

/** What the hub is asked to keep or to try. */
export function playbookOf(v: Values, id: bigint, enabled: boolean): Playbook {
  return create(PlaybookSchema, {
    id,
    name: v.name.trim(),
    enabled,
    ruleIds: v.rules,
    kind: KINDS[v.kind].kind,
    scope: v.isEverywhere && v.kind !== 'isolate' ? PlaybookScope.EVERY_HOST : PlaybookScope.HOST,
    minutes: Number(v.minutes),
    asks: v.asks,
    mostPerHour: Number(v.most),
    keep: parts(v.keep),
  })
}

/** What one does, in a sentence or two. */
export function does(p: Pick<Playbook, 'kind' | 'scope' | 'minutes' | 'asks'>): string {
  const where = p.kind === ActionKind.ISOLATE_HOST ? '' : p.scope === PlaybookScope.EVERY_HOST ? ' on every host' : ' on the host of the alert'
  return `${DOES[kindOf(p.kind)].label}${where} for ${length(p.minutes)}. ${p.asks ? 'An administrator has to agree each time.' : 'Nobody is asked.'}`
}

/** The rules it follows, by title; one that is gone by its id. */
export function rulesOf(s: Pick<PlaybookStatus, 'playbook' | 'ruleTitles'>): string {
  return (s.playbook?.ruleIds ?? []).map((id, i) => s.ruleTitles[i] || `${id} (gone)`).join(', ')
}

export function state(p: Pick<Playbook, 'enabled' | 'asks'>): { label: string; color: string } {
  if (!p.enabled) return { label: 'off', color: 'gray' }
  return p.asks ? { label: 'asks first', color: 'blue' } : { label: 'acts alone', color: 'teal' }
}

/** What a trial came to. */
export function outcome(t: Pick<TryPlaybookResponse, 'alerts' | 'runs' | 'over'>, asks: boolean): string {
  if (t.alerts === 0) return 'These rules raised no alert within the last 7 days.'
  const acts = asks ? 'asked an administrator' : 'acted'
  const many = t.runs === t.alerts ? 'each' : t.runs.toLocaleString()
  const runs = t.runs === 0 ? 'It would have done nothing.' : t.alerts === 1 ? `It would have ${acts}.` : `It would have ${acts} at ${many} of them.`
  const over = t.over === 0 ? '' : ` It would have left ${t.over.toLocaleString()} alone for being over its limit for an hour.`
  return `These rules raised ${count(t.alerts, 'alert')} within the last 7 days. ${runs}${over}`
}

/** One thing it would have done, or would not have. */
export function trialOf(t: Pick<Trial, 'target' | 'host'>, kind: Kind): string {
  const on = t.host === '' ? 'every host' : t.host
  if (kind === 'isolate') return `Cut ${on} off`
  const target = t.target === '' ? (kind === 'block' ? 'no address' : 'no account') : t.target
  return `${kind === 'block' ? 'Block' : 'Lock'} ${target} on ${on}`
}
