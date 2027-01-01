// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// What raises no alert: what the form of an exception holds, what the hub is
// asked for, and how the console words one.

import { create } from '@bufbuild/protobuf'
import type { Field } from '../gen/wardeon/v1/ingest_pb'
import { Comparison, ConditionSchema, ExceptionSchema, type Condition, type Exception } from '../gen/wardeon/v1/exception_pb'

/** The hub's own limits. */
export const MAX_CONDITIONS = 5
export const MAX_VALUE = 256
export const MAX_REASON = 500
const MIN_PART = 3
const MAX_YEARS = 10

export const COMPARISON: Record<Comparison, string> = {
  [Comparison.UNSPECIFIED]: 'is unknown to',
  [Comparison.IS]: 'is',
  [Comparison.STARTS_WITH]: 'starts with',
  [Comparison.ENDS_WITH]: 'ends with',
  [Comparison.CONTAINS]: 'contains',
  [Comparison.IN_NETWORK]: 'in network',
}

/** How long one holds: for so many days, until a day, or until it is removed. */
export type Length = '7' | '30' | '90' | '365' | 'day' | 'good'

export const LENGTHS: { value: Length; label: string }[] = [
  { value: '7', label: '7 days' },
  { value: '30', label: '30 days' },
  { value: '90', label: '90 days' },
  { value: '365', label: 'A year' },
  { value: 'day', label: 'Until a day I choose' },
  { value: 'good', label: 'Until somebody removes it' },
]

export interface Row {
  field: string
  comparison: Comparison
  value: string
}

/** What the form holds. */
export interface Values {
  isForEvery: boolean
  conditions: Row[]
  length: Length
  /** The last day, as a date field has it, if `length` says so. */
  day: string
  reason: string
  /** Whether the alert is closed as well. */
  closes: boolean
}

/**
 * The form for the alert whose rule is to be quiet, about `about` and what
 * else of `fields` is chosen.
 */
export function valuesOf(about: readonly Pick<Field, 'name' | 'value'>[], fields: readonly Pick<Field, 'name' | 'value'>[], closes: boolean): Values {
  const known = about.filter((a) => a.value !== '' && fields.some((f) => f.name === a.name))
  const conditions = known.slice(0, MAX_CONDITIONS).map((f) => ({ field: f.name, comparison: Comparison.IS, value: f.value }))
  return { isForEvery: false, conditions: conditions.length > 0 ? conditions : [EMPTY], length: '30', day: '', reason: '', closes }
}

export const EMPTY: Row = { field: '', comparison: Comparison.IS, value: '' }

/** The network of 256 addresses around an IPv4 address; anything else as it is. */
function networkAround(value: string): string {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(value) ? value.replace(/\d+$/, '0/24') : value
}

/**
 * A condition once another field or comparison is chosen. A field comes with
 * the value it has in the event, `fields`, and that address becomes the
 * network around it and back. What somebody typed stays.
 */
export function changed(row: Row, to: Partial<Omit<Row, 'value'>>, fields: readonly Pick<Field, 'name' | 'value'>[]): Row {
  const now = { ...row, ...to }
  const its = fields.find((f) => f.name === now.field)?.value ?? ''
  if (now.field !== row.field || (row.comparison === Comparison.IN_NETWORK && row.value === networkAround(its))) now.value = its
  return now.comparison === Comparison.IN_NETWORK && now.value === its ? { ...now, value: networkAround(its) } : now
}

/** The end of the day `days` after that of `now`, where the console is. */
function endOfDay(now: Date, days: number): Date {
  return new Date(now.getFullYear(), now.getMonth(), now.getDate() + days + 1)
}

/** The end of the day a date field has. */
function endOf(day: string): Date | undefined {
  const [, y, m, d] = /^(\d{4})-(\d\d)-(\d\d)$/.exec(day) ?? []
  if (y === undefined || m === undefined || d === undefined) return undefined
  return new Date(Number(y), Number(m) - 1, Number(d) + 1)
}

/** From when on the exception of this form holds no longer; 0 if it stays. */
export function until(v: Pick<Values, 'length' | 'day'>, now = new Date()): bigint {
  if (v.length === 'good') return 0n
  const end = v.length === 'day' ? endOf(v.day) : endOfDay(now, Number(v.length))
  return end === undefined ? 0n : BigInt(end.getTime()) * 1_000_000n
}

/** What is wrong with the form, by field; the hub says what else is. */
export function problems(v: Values, now = new Date()): Record<string, string> {
  const p: Record<string, string> = {}
  v.conditions.forEach((c, i) => {
    if (c.field === '') p[`conditions[${i}].field`] = 'Choose a field.'
    const text = c.value.trim()
    if (text === '') p[`conditions[${i}].value`] = 'Type a value.'
    else if (new TextEncoder().encode(c.value).length > MAX_VALUE) p[`conditions[${i}].value`] = 'This is too long. Use the part that matters.'
    else if (isPart(c.comparison) && [...c.value].length < MIN_PART) p[`conditions[${i}].value`] = `At least ${MIN_PART} characters: less is in nearly every value.`
    else if (c.comparison === Comparison.IS && c.field.endsWith('.ip') && text.includes('/')) p[`conditions[${i}].value`] = 'This is a network. Choose in network.'
    else if (c.comparison === Comparison.IN_NETWORK && !/^[\da-f.:]+(\/\d{1,3})?$/i.test(text)) p[`conditions[${i}].value`] = 'Type a network, such as 10.0.0.0/8.'
  })
  if (v.length === 'day') {
    const end = endOf(v.day)
    if (end === undefined) p.day = 'Choose the last day.'
    else if (end <= now) p.day = 'This day is over.'
    else if (end > new Date(now.getFullYear() + MAX_YEARS, now.getMonth(), now.getDate())) p.day = `At most ${MAX_YEARS} years from now.`
  }
  if (v.reason.trim() === '') p.reason = 'Write why, for whoever reads it later.'
  return p
}

function isPart(c: Comparison): boolean {
  return c === Comparison.STARTS_WITH || c === Comparison.ENDS_WITH || c === Comparison.CONTAINS
}

/** What the hub is asked to add. */
export function exceptionOf(v: Values, ruleId: string, now = new Date()): Exception {
  return create(ExceptionSchema, {
    ruleId: v.isForEvery ? '' : ruleId,
    conditions: v.conditions.map((c) => create(ConditionSchema, c)),
    reason: v.reason.trim(),
    untilUnixNanos: until(v, now),
  })
}

/**
 * What none of the conditions says although the event does: the address it
 * comes from, or else the host it is on. An attacker who writes the same
 * values is covered as well then.
 */
export function unsaid(conditions: readonly Pick<Row, 'field'>[], fields: readonly Pick<Field, 'name'>[]): 'address' | 'host' | undefined {
  const isSaid = (...names: string[]) => conditions.some((c) => names.includes(c.field))
  if (conditions.every((c) => c.field === '') || isSaid('source.ip')) return undefined
  if (fields.some((f) => f.name === 'source.ip')) return 'address'
  return isSaid('agent.name', 'host.name') ? undefined : 'host'
}

/** What an exception is called: the rule it is for. */
export function ruleOf(e: Pick<Exception, 'ruleId' | 'ruleTitle'>): string {
  if (e.ruleId === '') return 'Every rule'
  return e.ruleTitle === '' ? `Rule ${e.ruleId}` : e.ruleTitle
}

/** One condition as text. */
export function words(c: Pick<Condition, 'field' | 'comparison' | 'value'>): string {
  return `${c.field} ${COMPARISON[c.comparison]} ${c.value}`
}

export function hasEnded(e: Pick<Exception, 'untilUnixNanos'>, now = Date.now()): boolean {
  return e.untilUnixNanos !== 0n && e.untilUnixNanos / 1_000_000n <= BigInt(now)
}

/** Whether one is in force. */
export function state(e: Pick<Exception, 'untilUnixNanos' | 'problem'>, now = Date.now()): { label: string; color: string } {
  if (hasEnded(e, now)) return { label: 'ended', color: 'gray' }
  return e.problem === '' ? { label: 'in force', color: 'teal' } : { label: 'not used', color: 'red' }
}

/** The last moment one holds: its end is the first on which it does not. */
export function last(untilUnixNanos: bigint): bigint {
  return untilUnixNanos - 1_000_000n
}

/** The last day one holds, where the console is. */
export function lastDay(untilUnixNanos: bigint): string {
  return new Date(Number(last(untilUnixNanos) / 1_000_000n)).toLocaleDateString()
}

/** What is so once an exception with this end is added. */
export function added(untilUnixNanos: bigint): string {
  return untilUnixNanos === 0n ? 'The same raises no alert until somebody removes it.' : `The same raises no alert. Its last day is ${lastDay(untilUnixNanos)}.`
}

/** Those with `text` somewhere in what the console shows of them. */
export function matching(all: readonly Exception[], text: string): readonly Exception[] {
  const t = text.trim().toLowerCase()
  if (t === '') return all
  return all.filter((e) => [ruleOf(e), ...e.conditions.map(words), e.reason, e.by].some((s) => s.toLowerCase().includes(t)))
}
