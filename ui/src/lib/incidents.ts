// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// What an incident is made of, as the console tells it: its course in order
// of time, and what its alerts share.

import type { Alert, Incident, IncidentEntry, WorkEntry } from '../gen/wardeon/v1/detection_pb'
import type { Field } from '../gen/wardeon/v1/ingest_pb'
import { count, time } from './format'
import { deed, NOTE } from './work'

/** One thing in the course of an incident: an alert began, or somebody did something about some. */
export type Step =
  | { at: bigint; alert: Alert }
  | { at: bigint; by: string; did: string; note: string; about: string }

/** What happened and what people did about it, the first first. */
export function course(alerts: readonly Alert[], history: readonly IncidentEntry[]): Step[] {
  const titles = new Map(alerts.map((a) => [a.id, a.title]))
  const stood = new Map<bigint, WorkEntry>()
  const steps: Step[] = alerts.map((alert) => ({ at: alert.firstUnixNanos, alert }))
  for (const { entry, alerts: ids } of history) {
    const [first] = ids
    if (entry === undefined || first === undefined) continue
    // Of several, some may have stood like this before.
    const all = ids.map((id) => deed(stood.get(id), entry))
    const did = all.find((d) => d !== NOTE) ?? NOTE
    const one = ids.length === 1 ? titles.get(first) : undefined
    steps.push({ at: entry.timeUnixNanos, by: entry.by, did, note: entry.note, about: one ?? count(ids.length, 'alert') })
    for (const id of ids) stood.set(id, entry)
  }
  return steps.sort((a, b) => (a.at < b.at ? -1 : a.at > b.at ? 1 : 0))
}

/** The values of each field, under its name once. */
export function grouped(fields: readonly Field[]): [name: string, values: string[]][] {
  const all = new Map<string, string[]>()
  for (const { name, value } of fields) all.set(name, [...(all.get(name) ?? []), value])
  return [...all]
}

/** What an incident is about, in one line. */
export function involved(i: Incident): string {
  return grouped(i.involves).map(([name, values]) => `${name} = ${values.join(', ')}`).join('; ')
}

/** Whether `i` is an incident with these alerts alone: alerts of one rule are only if somebody said so. */
export function isStill(i: Incident, left: readonly Alert[]): boolean {
  return i.byHand ? left.length > 0 : new Set(left.map((a) => a.title)).size > 1
}

/** ATT&CK techniques among the tags of a rule, such as T1110.001. */
export function techniques(tags: readonly string[]): string[] {
  return tags.filter((t) => /^attack\.t\d{4}(\.\d{3})?$/.test(t)).map((t) => t.slice('attack.'.length).toUpperCase())
}

/** An incident as a choice among others, which may have the same title. */
export function called(i: Incident): string {
  return `${i.title} (${count(i.alerts.length, 'alert')}, since ${time(i.firstUnixNanos)})`
}
