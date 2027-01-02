// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// The rules in words, and the form one is written in.

import type { QueryClient } from '@tanstack/react-query'
import { RuleState, type Rule } from '../gen/wardeon/v1/detection_pb'
import type { TryRuleResponse } from '../gen/wardeon/v1/rule_pb'
import { count } from './format'

/** What the hub knows of rules is under this key. */
export const RULES = ['detection', 'rules'] as const

/** Has all that depends on the rules asked for again: the map and the overview count them too. */
export async function afresh(client: QueryClient): Promise<void> {
  await Promise.all([client.invalidateQueries({ queryKey: ['detection'] }), client.invalidateQueries({ queryKey: ['hub', 'status'] })])
}

/** The hub's own limits: characters of a filter, and bytes of a rule. */
export const MAX_FILTER = 100
export const MAX_TEXT_BYTES = 64 * 1024

/** All the rules are read, tested and put in force, or held against a lot of events. */
export const CHANGE_MS = 40_000

export const STATE: Record<RuleState, { label: string; color: string }> = {
  [RuleState.UNSPECIFIED]: { label: 'unknown', color: 'gray' },
  [RuleState.RUNNING]: { label: 'running', color: 'teal' },
  [RuleState.OFF]: { label: 'off', color: 'gray' },
  [RuleState.FAILED]: { label: 'failed', color: 'red' },
}

/** The rule that is from there. */
export function oneOf(origin: string): string {
  return origin === 'built in' ? 'the one that came with Wardeon' : `the one from ${origin}`
}

/** What a rule was tested on before it was let run. */
export function tests(r: Rule): string {
  if (r.attackTests === 0 && r.benignTests === 0) return 'none'
  return `${count(r.attackTests, 'attack')}, ${r.benignTests} benign`
}

/** An id no other rule has. `crypto.randomUUID` is not there on a plain http address. */
export function newId(): string {
  const b = crypto.getRandomValues(new Uint8Array(16))
  const hex = [...b].map((n, i) => (i === 6 ? (n & 0x0f) | 0x40 : i === 8 ? (n & 0x3f) | 0x80 : n).toString(16).padStart(2, '0')).join('')
  return [hex.slice(0, 8), hex.slice(8, 12), hex.slice(12, 16), hex.slice(16, 20), hex.slice(20)].join('-')
}

/** A rule to begin with, which runs as it is. */
export function blank(id: string): string {
  return `title: Backup failed
id: ${id}
status: experimental
level: medium
description: >-
  The nightly backup of a host did not finish, so what was written since the
  last one is in one place only.
tags: []
logsource:
  product: linux
detection:
  selection:
    message|contains: backup failed
  condition: selection
falsepositives:
  - Somebody stopped the backup on purpose
# It runs only while it finds every attack and none of the benign events.
wardeon:
  tests:
    attack:
      - source: journald
        message: "nightly backup failed: no space left"
    benign:
      - source: journald
        message: nightly backup finished
`
}

/** The same rule with an id of its own, to write another from. */
export function copied(text: string, id: string): string {
  return /^id:.*$/m.test(text) ? text.replace(/^id:.*$/m, () => `id: ${id}`) : `id: ${id}\n${text}`
}

/** What is wrong with the text, as far as the console can tell. */
export function textProblem(text: string): string | undefined {
  if (text.trim() === '') return 'Write the rule.'
  return new TextEncoder().encode(text).length > MAX_TEXT_BYTES ? 'This is too long for a rule, which is 64 KiB at most.' : undefined
}

/** Over how many hours of stored events a rule is tried. */
export const PASTS = [
  { value: '0', label: 'None, only its own tests' },
  { value: '24', label: 'The last 24 hours' },
  { value: '168', label: 'The last 7 days' },
  { value: '720', label: 'The last 30 days' },
]

/** What came of a trial on stored events. */
export function outcome(r: TryRuleResponse): string {
  if (r.looked === 0n) return 'No events are stored for that time, so it was held against none.'
  const found = r.matches === 0n ? 'It matches nothing' : `It matches ${count(r.matches, 'time')}`
  return `${found} in ${count(r.looked, 'stored event')}.`
}
