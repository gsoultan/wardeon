// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// How the console writes what the hub stores: times, sizes, severities, and
// the searches it offers for a value someone clicked.

import { Severity } from '../gen/wardeon/v1/ingest_pb'
import type { TimeRange } from '../store/ui'

export const SEVERITY: Record<Severity, { label: string; color: string }> = {
  [Severity.UNSPECIFIED]: { label: 'info', color: 'gray' },
  [Severity.INFO]: { label: 'info', color: 'gray' },
  [Severity.LOW]: { label: 'low', color: 'blue' },
  [Severity.MEDIUM]: { label: 'medium', color: 'yellow' },
  [Severity.HIGH]: { label: 'high', color: 'orange' },
  [Severity.CRITICAL]: { label: 'critical', color: 'red' },
}

/** A time from the hub, in the analyst's own time zone. */
export function time(nanos: bigint): string {
  return new Date(Number(nanos / 1_000_000n)).toLocaleString()
}

/** The day of a date from the hub that has no time, which is the same everywhere. */
export function day(nanos: bigint): string {
  return new Date(Number(nanos / 1_000_000n)).toLocaleDateString(undefined, { timeZone: 'UTC' })
}

/** How long ago a time from the hub was, in words. */
export function ago(nanos: bigint, now = Date.now()): string {
  const s = Math.max(0, Math.round((now - Number(nanos / 1_000_000n)) / 1000))
  if (s < 60) return 'less than a minute ago'
  if (s < 3600) return `${count(Math.floor(s / 60), 'minute')} ago`
  if (s < 86_400) return `${count(Math.floor(s / 3600), 'hour')} ago`
  return `${count(Math.floor(s / 86_400), 'day')} ago`
}

/** `n things`, or `1 thing`. */
export function count(n: number | bigint, one: string, many = `${one}s`): string {
  return `${n.toLocaleString()} ${n === 1 || n === 1n ? one : many}`
}

/** What the hub says about a failure, as a sentence. */
export function sentence(text: string): string {
  const words = text.replace(/ \(os error \d+\)/, '')
  return `${words.charAt(0).toUpperCase()}${words.slice(1)}${/[.!?]$/.test(words) ? '' : '.'}`
}

/** Bytes in the largest unit that leaves a whole number to read. */
export function bytes(n: bigint): string {
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB']
  let size = Number(n)
  let unit = 0
  while (size >= 1024 && unit < units.length - 1) {
    size /= 1024
    unit += 1
  }
  return `${size < 10 && unit > 0 ? size.toFixed(1) : Math.round(size)} ${units[unit]}`
}

/** The time range in words. */
export const LAST: Record<TimeRange, string> = { '1h': 'The last hour', '24h': 'The last 24 hours', '7d': 'The last 7 days', '30d': 'The last 30 days' }

const HOURS: Record<TimeRange, bigint> = { '1h': 1n, '24h': 24n, '7d': 168n, '30d': 720n }

/** Where the chosen time range starts, in nanoseconds since the Unix epoch. */
export function since(range: TimeRange, now = Date.now()): bigint {
  return (BigInt(now) - HOURS[range] * 3_600_000n) * 1_000_000n
}

// Keys the search language gives a meaning of its own.
const SPECIAL = new Set(['level', 'severity', 'source', 'ts', 'time', 'range', 'since', 'until', 'body', 'message', 'in', 'and', 'or', 'not', 'exists', 'missing', 'phrase'])

/** Text as the search language takes it, whatever is in it. */
export function quote(text: string): string {
  const plain = text.replace(/[\\"]/g, '\\$&').replace(/[\x00-\x1f]/g, (c) => `\\x${c.charCodeAt(0).toString(16).padStart(2, '0')}`)
  return `"${plain}"`
}

/**
 * The search for events with this field and value. Both come from a host an
 * attacker may control, so they are quoted wherever they could be read as
 * anything else. A value the hub stores as a number or a boolean must stay
 * unquoted to match: those that print back as they came.
 */
export function searchFor(name: string, value: string): string {
  const key = /^[A-Za-z_][\w.]*$/.test(name) && !SPECIAL.has(name.toLowerCase()) ? name : quote(name)
  return `${key} = ${value === 'true' || value === 'false' || isNumber(value) ? value : quote(value)}`
}

/** Whether the hub stores this text as a number: a 64-bit whole one, or a decimal. */
function isNumber(text: string): boolean {
  if (/^-?\d{1,19}$/.test(text)) {
    const n = BigInt(text)
    return String(n) === text && BigInt.asIntN(64, n) === n
  }
  return /^-?\d+\.\d+$/.test(text) && text.length <= 20 && String(Number(text)) === text
}
