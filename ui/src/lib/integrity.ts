// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// What an agent tells of a file that is created, changed or deleted, as the
// console shows it. Paths and values are text from a host an attacker may
// control.

import type { Event } from '../gen/wardeon/v1/ingest_pb'
import { bytes, quote, searchFor } from './format'

export type Kind = 'all' | 'created' | 'changed' | 'deleted'

/** The longest filter; no path is longer than that on Linux. */
export const MAX_FILTER = 1000

const ACTIONS: Record<Kind, string> = {
  all: '',
  created: 'created',
  changed: 'modified, attributes-modified',
  deleted: 'deleted',
}

/**
 * The search for changes of one kind to the files the filter names: those
 * below a path if it is one, else those with it in their path or with it as
 * their host.
 */
export function changesQuery(kind: Kind, filter: string): string {
  const parts = ['source = "wardeon.integrity"']
  if (kind !== 'all') parts.push(`event.action in (${ACTIONS[kind]})`)
  if (filter.startsWith('/')) parts.push(`file.path ^= ${quote(filter)}`)
  else if (filter !== '') parts.push(`(message ~ ${quote(filter)} or ${searchFor('host.name', filter)})`)
  return parts.join(' and ')
}

/** One thing about a file, before and after; empty where it is not known. */
export interface Difference {
  what: string
  before: string
  now: string
  changed: boolean
}

export interface FileChange {
  action: string
  /** Empty for what is not about one file, such as the start of the checks. */
  path: string
  host: string
  differences: Difference[]
}

const RWX = ['---', '--x', '-w-', '-wx', 'r--', 'r-x', 'rw-', 'rwx']

/** `4755` as `4755 (rwxr-xr-x, runs as its owner)`; anything else as it is. */
export function modeText(mode: string): string {
  if (!/^[0-7]{4}$/.test(mode)) return mode
  const [special = 0, ...who] = [...mode].map(Number)
  const notes = [who.map((w) => RWX[w]).join('')]
  if (special & 4) notes.push('runs as its owner')
  if (special & 2) notes.push('runs as its group')
  if ((who[2] ?? 0) & 2 && !(special & 1)) notes.push('anyone may change it')
  return `${mode} (${notes.join(', ')})`
}

function sizeText(size: string): string {
  if (!/^\d{1,19}$/.test(size)) return size
  const text = bytes(BigInt(size))
  return text.endsWith(' B') ? text : `${text} (${BigInt(size).toLocaleString()} bytes)`
}

/** A time as the agent writes it, in the analyst's own time zone. */
function written(text: string): string {
  const at = Date.parse(text)
  return Number.isNaN(at) ? text : new Date(at).toLocaleString()
}

export function fileChange(e: Event): FileChange {
  const fields = new Map(e.fields.map((f) => [f.name, f.value]))
  const get = (name: string) => fields.get(name) ?? ''
  const action = get('event.action')
  const owner = (at: string) => (get(`${at}.uid`) === '' ? '' : `${get(`${at}.uid`)}:${get(`${at}.gid`)}`)
  const as = (what: string, value: string, was: string): Difference => {
    if (action === 'deleted') return { what, before: value, now: '', changed: false }
    if (action === 'created') return { what, before: '', now: value, changed: false }
    return { what, before: was === '' ? value : was, now: value, changed: was !== '' && was !== value }
  }
  const all = [
    as('Type', get('file.type'), ''),
    as('SHA-256', get('file.hash.sha256'), get('file.previous.hash.sha256')),
    as('Size', sizeText(get('file.size')), sizeText(get('file.previous.size'))),
    as('Mode', modeText(get('file.mode')), modeText(get('file.previous.mode'))),
    as('Owner', owner('file'), owner('file.previous')),
    as('Points to', get('file.target_path'), ''),
    { what: 'Last written', before: '', now: '', changed: false, [action === 'deleted' ? 'before' : 'now']: written(get('file.mtime')) },
  ]
  return {
    action,
    path: get('file.path'),
    host: get('host.name'),
    differences: all.filter((d) => d.before !== '' || d.now !== ''),
  }
}
