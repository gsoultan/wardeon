// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// Lists of what is known to be bad: what the form of one holds, what the hub
// is asked for, and how the console words one.

import { create } from '@bufbuild/protobuf'
import { ThreatListSchema, type ThreatList, type ThreatListStatus } from '../gen/wardeon/v1/threat_pb'
import { count } from './format'

/** The hub's own limits. */
export const MAX_LISTS = 20
export const MAX_NAME = 60
export const MAX_URL = 2048
export const MAX_ENTRIES = 256 * 1024

/** Lists that anybody may use, as their publishers say, and what those ask for. */
export interface Known {
  name: string
  url: string
  hours: number
  about: string
  page: string
}

export const KNOWN: readonly Known[] = [
  { name: 'Spamhaus DROP', url: 'https://www.spamhaus.org/drop/drop_v4.json', hours: 24, about: 'Networks that criminals have taken over or rent, by The Spamhaus Project.', page: 'https://www.spamhaus.org/drop/' },
  { name: 'Spamhaus DROP for IPv6', url: 'https://www.spamhaus.org/drop/drop_v6.json', hours: 24, about: 'The same for IPv6, by The Spamhaus Project.', page: 'https://www.spamhaus.org/drop/' },
  { name: 'Feodo Tracker', url: 'https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt', hours: 1, about: 'Servers that command botnets, by abuse.ch. It is empty while none is known.', page: 'https://feodotracker.abuse.ch/blocklist/' },
  { name: 'Tor exits', url: 'https://check.torproject.org/torbulkexitlist', hours: 6, about: 'Where the Tor network meets the internet, by The Tor Project. Most who use it mean no harm.', page: 'https://check.torproject.org/api/bulk' },
]

export type From = 'web' | 'here'

/** What the form holds. */
export interface Values {
  from: From
  name: string
  url: string
  hours: string
  entries: string
}

export const HOURS: { value: string; label: string }[] = [
  { value: '1', label: 'Every hour' },
  { value: '6', label: 'Every 6 hours' },
  { value: '24', label: 'Once a day' },
  { value: '168', label: 'Once a week' },
]

/** How often it can be, with `hours` among them if the form would not offer it. */
export function rhythms(hours: string): { value: string; label: string }[] {
  return HOURS.some((h) => h.value === hours) ? HOURS : [...HOURS, { value: hours, label: `Every ${hours} hours` }]
}

/** The form for `l`, on which `entries` are written, or for a new one. */
export function valuesOf(l: ThreatList | undefined, entries: string): Values {
  return { from: l && !l.isWeb ? 'here' : 'web', name: l?.name ?? '', url: '', hours: String(l?.hours || 24), entries }
}

/** What is wrong with the form, by field; the hub says what else is. */
export function problems(v: Values, before: ThreatList | undefined): Partial<Record<keyof Values, string>> {
  const p: Partial<Record<keyof Values, string>> = {}
  if (v.name.trim() === '') p.name = 'Type a name for it.'
  if (v.from === 'web') {
    const url = v.url.trim()
    if (url === '' && !before?.isWeb) p.url = 'Type the address.'
    if (url !== '' && !/^https?:\/\/[^/]/.test(url)) p.url = 'It begins with https:// or http://.'
  } else if (v.entries.trim() === '') p.entries = 'Write at least one.'
  return p
}

/** What the hub is asked to keep. */
export function listOf(v: Values, id: bigint, enabled: boolean): ThreatList {
  const isWeb = v.from === 'web'
  return create(ThreatListSchema, {
    id,
    name: v.name.trim(),
    enabled,
    isWeb,
    ...(isWeb ? { url: v.url.trim(), hours: Number(v.hours) } : { entries: v.entries }),
  })
}

export function state(s: Pick<ThreatListStatus, 'list' | 'problem' | 'isGetting' | 'gotUnixNanos'>): { label: string; color: string } {
  if (!s.list?.enabled) return { label: 'off', color: 'gray' }
  if (s.isGetting) return { label: 'getting it', color: 'blue' }
  if (s.problem !== '') return { label: 'failing', color: 'red' }
  return s.list.isWeb && s.gotUnixNanos === 0n ? { label: 'waiting', color: 'blue' } : { label: 'on', color: 'teal' }
}

/** Where one is from. */
export function sourceOf(s: Pick<ThreatListStatus, 'list' | 'origin'>): string {
  const l = s.list
  if (!l?.isWeb) return 'Written here.'
  const often = rhythms(String(l.hours)).find((h) => h.value === String(l.hours))?.label ?? ''
  return `${often} from ${s.origin.replace(/^https?:\/\//, '')}.`
}

/** What is on one. */
export function holds(s: Pick<ThreatListStatus, 'networks' | 'names' | 'hashes'>): string {
  const all = [
    s.networks > 0 && count(s.networks, 'address or network', 'addresses and networks'),
    s.names > 0 && count(s.names, 'domain'),
    s.hashes > 0 && count(s.hashes, 'file'),
  ].filter((t) => t !== false)
  return all.length === 0 ? 'nothing' : all.join(', ')
}
