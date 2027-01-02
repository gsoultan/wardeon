// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// Dashboards and the searches that are kept: what the forms hold, what the
// hub is asked for, and how its answers are worded.

import { create } from '@bufbuild/protobuf'
import type { QueryClient } from '@tanstack/react-query'
import { DashboardSchema, Look, Measure, PanelSchema, QuestionSchema, Subject, type CountResponse, type Dashboard, type Panel, type Question, type Tally } from '../gen/wardeon/v1/dashboard_pb'
import type { SearchEventsResponse } from '../gen/wardeon/v1/hub_pb'
import { Severity } from '../gen/wardeon/v1/ingest_pb'
import { isTechnique, titleOf } from './attack'
import { colours, REST, SERIES } from './charts'
import { countryOf, isCountry } from './countries'
import { bytes, quote, searchFor, SEVERITY } from './format'

/** What the hub knows of dashboards, and of searches, is under these keys. */
export const DASHBOARDS = ['dashboards'] as const
export const SEARCHES = ['searches'] as const

export function afresh(client: QueryClient): Promise<void> {
  return client.invalidateQueries({ queryKey: DASHBOARDS })
}

/** The hub's own limits. */
export const MAX_DASHBOARDS = 100
export const MAX_SEARCHES = 200
export const MAX_PANELS = 20
export const MAX_NAME = 100
export const MAX_ABOUT = 500
export const MAX_SEARCH = 2000
const MAX_FIELD = 128
const MOST = { [Look.TOP]: 50, [Look.EVENTS]: 50, [Look.TIME]: 6 } as const

/** What is shown when a panel does not say. */
const USUAL = { [Look.TOP]: 10, [Look.EVENTS]: 10, [Look.TIME]: 5 } as const

/** How many groups or events a panel shows; 0 for one number, which has none. */
export function shownBy(p: Pick<Panel, 'look' | 'limit'>): number {
  if (p.look === Look.TOP || p.look === Look.EVENTS || p.look === Look.TIME) return p.limit === 0 ? USUAL[p.look] : p.limit
  return 0
}

export const LOOKS: { value: string; label: string }[] = [
  { value: String(Look.NUMBER), label: 'One number' },
  { value: String(Look.TIME), label: 'Over time' },
  { value: String(Look.TOP), label: 'The largest groups' },
  { value: String(Look.EVENTS), label: 'The latest events' },
]

export const SUBJECTS = [
  { value: String(Subject.EVENTS), label: 'Events' },
  { value: String(Subject.ALERTS), label: 'Alerts' },
]

export const MEASURES = [
  { value: String(Measure.COUNT), label: 'How many there are' },
  { value: String(Measure.SUM), label: 'The sum of a field' },
  { value: String(Measure.AVERAGE), label: 'The average of a field' },
  { value: String(Measure.LARGEST), label: 'The largest value of a field' },
]

/** Fields to group by that are offered; any other can be typed. */
export const GROUPS: Record<'events' | 'alerts', readonly string[]> = {
  events: ['source', 'level', 'host.name', 'source.ip', 'source.geo.country_iso_code', 'destination.ip', 'destination.port', 'destination.geo.country_iso_code', 'user.name', 'event.category', 'event.action', 'event.outcome', 'process.name', 'file.path', 'http.request.method', 'http.response.status_code', 'url.path', 'rule.name'],
  alerts: ['rule', 'level', 'status', 'verdict', 'owner', 'technique', 'source', 'host.name', 'source.ip', 'user.name'],
}
export const NUMBERS = ['source.bytes', 'destination.bytes', 'http.response.bytes', 'http.request.bytes', 'event.duration']

/** What the form of a panel holds. */
export interface Values {
  title: string
  look: string
  subject: string
  search: string
  minSeverity: string
  by: string
  measure: string
  field: string
  limit: string
  isWide: boolean
}

export function valuesOf(p: Panel | undefined): Values {
  const q = p?.question
  return {
    title: p?.title ?? '',
    look: String(p?.look ?? Look.TIME),
    subject: String(q?.subject ?? Subject.EVENTS),
    search: q?.search ?? '',
    minSeverity: String(q?.minSeverity ?? Severity.UNSPECIFIED),
    by: q?.by ?? '',
    measure: String(q?.measure || Measure.COUNT),
    field: q?.field ?? '',
    limit: String(p === undefined ? USUAL[Look.TIME] : shownBy(p) || USUAL[Look.TOP]),
    isWide: p?.wide ?? false,
  }
}

/** Which questions the form asks, as it is filled in. */
export function asks(v: Values) {
  const look = Number(v.look) as Look
  const isOfAlerts = look !== Look.EVENTS && v.subject === String(Subject.ALERTS)
  const measures = !isOfAlerts && look !== Look.EVENTS
  return {
    subject: look !== Look.EVENTS,
    search: !isOfAlerts,
    by: look === Look.TOP || look === Look.TIME,
    measure: measures,
    field: measures && v.measure !== String(Measure.COUNT),
    limit: look === Look.TOP || look === Look.EVENTS || (look === Look.TIME && v.by.trim() !== ''),
  }
}

/** The most groups or events a panel can show. */
function mostOf(look: string): number {
  return look === String(Look.TIME) ? MOST[Look.TIME] : MOST[Look.TOP]
}

/** The values when another look is chosen: so many lines are no chart. */
export function relooked(v: Values, look: string): Values {
  const was = Number(v.look) as Look
  const usual = was === Look.TIME || look === String(Look.TIME) ? String(USUAL[look === String(Look.TIME) ? Look.TIME : Look.TOP]) : v.limit
  return { ...v, look, limit: was === Number(look) ? v.limit : usual }
}

export function panelOf(v: Values): Panel {
  const is = asks(v)
  return create(PanelSchema, {
    title: v.title.trim(),
    look: Number(v.look) as Look,
    limit: is.limit ? Number(v.limit) : 0,
    wide: v.isWide,
    question: create(QuestionSchema, {
      subject: is.subject ? (Number(v.subject) as Subject) : Subject.EVENTS,
      search: is.search ? v.search.trim() : '',
      minSeverity: is.search ? Severity.UNSPECIFIED : (Number(v.minSeverity) as Severity),
      by: is.by ? v.by.trim() : '',
      measure: is.field ? (Number(v.measure) as Measure) : Measure.COUNT,
      field: is.field ? v.field.trim() : '',
    }),
  })
}

function fieldProblem(name: string): string | undefined {
  if (!/^[\x21-\x7e]+$/.test(name)) return 'A field is written without spaces, such as source.ip.'
  return name.length > MAX_FIELD ? 'This is too long for the name of a field.' : undefined
}

/** What is wrong with the form, by the names of its fields. */
export function problems(v: Values): Partial<Record<keyof Values, string>> {
  const is = asks(v)
  const found: Partial<Record<keyof Values, string>> = {}
  const set = (name: keyof Values, why: string | undefined) => { if (why !== undefined) found[name] = why }
  if (v.title.trim() === '') found.title = 'Give it a title.'
  if (is.search && new TextEncoder().encode(v.search.trim()).length > MAX_SEARCH) found.search = 'This is too long for a search.'
  const by = v.by.trim()
  if (is.by && by !== '') set('by', fieldProblem(by))
  if (v.look === String(Look.TOP) && by === '') found.by = 'Say what the groups are of, such as source.ip.'
  if (is.field) set('field', v.field.trim() === '' ? 'Name the field with the numbers.' : fieldProblem(v.field.trim()))
  const [n, most] = [Number(v.limit), mostOf(v.look)]
  if (is.limit && (!Number.isInteger(n) || n < 1 || n > most)) found.limit = `From 1 to ${most}.`
  return found
}

/** What a dashboard is saved as. */
export function dashboardOf(before: Dashboard | undefined, v: { name: string; about: string; panels: readonly Panel[] }): Dashboard {
  return create(DashboardSchema, { id: before?.id ?? '', name: v.name.trim(), description: v.about.trim(), panels: [...v.panels], changedUnixNanos: before?.changedUnixNanos ?? 0n })
}

/** The name a copy begins with. */
export function copyName(name: string): string {
  return `Copy of ${name}`.slice(0, MAX_NAME)
}

/** `all` with the one at `from` moved to `to`. */
export function moved<T>(all: readonly T[], from: number, to: number): T[] {
  const [one, rest] = [all.slice(from, from + 1), all.filter((_, i) => i !== from)]
  return [...rest.slice(0, to), ...one, ...rest.slice(to)]
}

const MEASURED: Record<Measure, (field: string) => string> = {
  [Measure.UNSPECIFIED]: () => '',
  [Measure.COUNT]: () => '',
  [Measure.SUM]: (f) => `the sum of ${f}`,
  [Measure.AVERAGE]: (f) => `the average of ${f}`,
  [Measure.LARGEST]: (f) => `the largest ${f}`,
}

/** What a panel shows, in words. */
export function words(p: Panel): string {
  const q = p.question
  if (q === undefined) return ''
  const isOfAlerts = q.subject === Subject.ALERTS
  const what = MEASURED[q.measure](q.field)
  const of = isOfAlerts
    ? q.minSeverity > Severity.INFO ? `alerts, ${SEVERITY[q.minSeverity].label}${q.minSeverity === Severity.CRITICAL ? '' : ' and up'}` : 'alerts'
    : q.search === '' ? 'all events' : `events with ${q.search}`
  const whole = what === '' ? of : `${what} in ${of}`
  const text = {
    [Look.UNSPECIFIED]: whole,
    [Look.NUMBER]: `One number: ${whole}`,
    [Look.TIME]: `Over time: ${whole}${q.by === '' ? '' : `, for each ${q.by}`}`,
    [Look.TOP]: `The ${shownBy(p)} ${q.by} with the most: ${whole}`,
    [Look.EVENTS]: `The latest ${shownBy(p)}: ${whole}`,
  }[p.look]
  return `${text}.`
}

/** What is measured, above a column of numbers. */
export function measured(q: Question): string {
  const text = MEASURED[q.measure](q.field) || (q.subject === Subject.ALERTS ? 'alerts' : 'events')
  return text.charAt(0).toUpperCase() + text.slice(1)
}

/** Whether what is measured is so many bytes. */
export function isOfBytes(q: Question): boolean {
  return q.measure !== Measure.COUNT && /(^|[._])bytes$/.test(q.field)
}

/** A number as it is read. An average of nothing is none. */
export function figure(n: number, q: Question): string {
  if (Number.isNaN(n)) return '—'
  if (isOfBytes(q) && n >= 0) return bytes(BigInt(Math.round(n)))
  return n.toLocaleString(undefined, { maximumFractionDigits: Math.abs(n) < 100 ? 2 : 0 })
}

/** Whether an average or a largest number was asked of nothing. */
export function isOfNothing(q: Question, r: Pick<CountResponse, 'total'>): boolean {
  return (q.measure === Measure.AVERAGE || q.measure === Measure.LARGEST) && (r.total?.count ?? 0) === 0
}

/** A number in few letters, for an axis. */
export function short(n: number, q: Question): string {
  if (isOfBytes(q) && n >= 0) return bytes(BigInt(Math.round(n)))
  return n.toLocaleString(undefined, { notation: 'compact', maximumFractionDigits: 2 })
}

const LEVEL = new Map([Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL].map((s) => [SEVERITY[s].label, s]))

/** What a group is called. */
export function groupName(q: Question, t: Pick<Tally, 'value' | 'name'>): string {
  if (t.name !== '') return t.name
  if (t.value === '') return '(empty)'
  if (isCountry(q.by)) return countryOf(t.value) || t.value
  return q.by === 'technique' ? titleOf(t.value) : t.value
}

/** Where a group leads to: a search for its events, or its rule or alerts. */
export type Way = { to: 'search'; q: string } | { to: 'rule'; id: string } | { to: 'technique'; id: string } | undefined

export function wayTo(q: Question, t: Pick<Tally, 'value'>): Way {
  if (q.subject === Subject.ALERTS) {
    if (q.by === 'rule') return t.value === '' ? undefined : { to: 'rule', id: t.value }
    if (q.by === 'technique') return isTechnique(t.value) ? { to: 'technique', id: t.value } : undefined
    if (['level', 'status', 'verdict', 'owner', 'source'].includes(q.by)) return undefined
    return { to: 'search', q: searchFor(q.by, t.value) }
  }
  const one = q.by === 'level' ? `level = ${t.value}` : q.by === 'source' ? `source = ${quote(t.value)}` : searchFor(q.by, t.value)
  return { to: 'search', q: both(q.search, one) }
}

/** The search for what both find. */
function both(search: string, one: string): string {
  if (search === '') return one
  return /\bor\b/i.test(search) ? `(${search}) and ${one}` : `${search} and ${one}`
}

/** One line or part of a chart over time. */
export interface Series {
  key: string
  name: string
  color: string
  steps: readonly number[]
}

/**
 * Whether the groups make up the total, so that they can stand on each
 * other: an average does not, nor do hosts of which an alert has two.
 */
export function addsUp(q: Question): boolean {
  if (q.measure !== Measure.COUNT && q.measure !== Measure.SUM) return false
  return q.subject === Subject.EVENTS || ['', 'rule', 'level', 'status', 'verdict', 'owner', 'source'].includes(q.by)
}

/** The colours of a level are those it has everywhere. */
const LEVELS: Record<string, string> = {
  info: 'var(--mantine-color-gray-6)',
  low: 'var(--mantine-color-blue-5)',
  medium: 'var(--mantine-color-yellow-5)',
  high: 'var(--mantine-color-orange-6)',
  critical: 'var(--mantine-color-red-7)',
}

/** What a chart over time draws, and the colours to begin with the next time. */
export function series(q: Question, r: Pick<CountResponse, 'groups' | 'total' | 'ungrouped'>, before: ReadonlyMap<string, number>): { lines: Series[]; given: ReadonlyMap<string, number> } {
  const total = r.total?.steps ?? []
  if (q.by === '') return { lines: [{ key: '', name: measured(q), color: SERIES[0] ?? REST, steps: total }], given: before }
  const groups = q.by === 'level' ? [...r.groups].sort((a, b) => (LEVEL.get(a.value) ?? 0) - (LEVEL.get(b.value) ?? 0)) : r.groups
  const given = q.by === 'level' ? before : colours(before, groups.map((g) => g.value))
  const lines = groups.map((g) => ({ key: `=${g.value}`, name: groupName(q, g), color: (q.by === 'level' ? LEVELS[g.value] : SERIES[given.get(g.value) ?? 0]) ?? REST, steps: g.steps }))
  if (!addsUp(q)) return { lines, given }
  // What the rest comes to, so that the whole stays true.
  const rest = total.map((n, i) => Math.max(0, n - groups.reduce((sum, g) => sum + (g.steps[i] ?? 0), 0)))
  return { lines: rest.some((n) => n > 0) ? [...lines, { key: '', name: r.groups.length > 0 ? 'All others' : `Without ${q.by}`, color: REST, steps: rest }] : lines, given }
}

/** How many groups are in the answer but not told, where nothing else says so; `at least` that many if there were too many to count. */
export function unseen(q: Question, r: Pick<CountResponse, 'groups' | 'groupCount' | 'approximate'>, figures: (n: number) => string): string | undefined {
  const left = r.groupCount - r.groups.length
  if (q.by === '' || left <= 0) return undefined
  return `${r.approximate ? 'At least ' : ''}${figures(left)} more ${left === 1 ? 'is' : 'are'} not shown.`
}

/** What there is to know about events that are not all there are. */
export function shortfall(r: Pick<SearchEventsResponse, 'outOfTime' | 'damagedBlocks' | 'events'>): string[] {
  const found: string[] = []
  if (r.outOfTime && r.events.length > 0) found.push('The hub stopped after a few seconds, before it had looked through the whole time range.')
  if (r.damagedBlocks > 0n) found.push("Part of the hub's disk is damaged, so some may be missing here.")
  return found
}

/** What there is to know about numbers that are not of everything. */
export function remarks(q: Question, r: CountResponse, after: bigint, write: (nanos: bigint) => string, figures: (n: number) => string): string[] {
  const found: string[] = []
  // The hub keeps events for so long, and counts for a few seconds, the latest first.
  if (r.countedAfterUnixNanos > after + 60_000_000_000n) found.push(`Only what came since ${write(r.countedAfterUnixNanos)} is counted. What is older was too much to count at once, or is not stored any more.`)
  if (r.approximate) found.push('There are too many groups to count each, so the numbers may be a little low.')
  if (r.ungrouped > 0 && q.by !== '') found.push(`${figures(r.ungrouped)} of ${figures(r.total?.count ?? 0)} have no ${q.by}.`)
  if (r.damagedBlocks > 0n) found.push("Part of the hub's disk is damaged, so some may be missing here.")
  return found
}

/** A table as a file that spreadsheets open. Its values may come from an attacker: none is a formula. */
export function csv(rows: readonly (readonly (string | number)[])[]): string {
  const cell = (v: string | number) => {
    if (typeof v === 'number') return Number.isNaN(v) ? '' : String(v)
    const text = /^[=+\-@\t\r]/.test(v) ? `'${v}` : v
    return /[",\r\n]/.test(text) ? `"${text.replaceAll('"', '""')}"` : text
  }
  return rows.map((r) => `${r.map(cell).join(',')}\r\n`).join('')
}

/** The answer of a panel as rows, its names first. */
export function rowsOf(p: Panel, r: CountResponse): (string | number)[][] {
  const q = p.question
  if (q === undefined) return []
  const what = measured(q)
  if (p.look === Look.NUMBER) return [[what], [isOfNothing(q, r) ? NaN : (r.total?.number ?? 0)]]
  if (p.look === Look.TOP) {
    const isNamed = r.groups.some((g) => groupName(q, g) !== g.value)
    return [[q.by, ...(isNamed ? ['name'] : []), what], ...r.groups.map((g) => [g.value, ...(isNamed ? [groupName(q, g)] : []), g.number])]
  }
  const { lines } = series(q, r, new Map())
  const [first, each] = [Number(r.firstStepUnixNanos / 1_000_000n), Number(r.stepNanos / 1_000_000n)]
  return [['from', ...lines.map((l) => l.name)], ...(r.total?.steps ?? []).map((_, i) => [new Date(first + i * each).toISOString(), ...lines.map((l) => l.steps[i] ?? 0)])]
}

/** The name of a file for it. */
export function fileName(title: string): string {
  return `${title.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'panel'}.csv`
}
