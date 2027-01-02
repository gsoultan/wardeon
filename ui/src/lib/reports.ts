// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// Dashboards sent on a schedule: what the form holds, what the hub takes, and
// how the console words when one is sent.

import { create } from '@bufbuild/protobuf'
import { Every, ReportSchema, type Report, type ReportStatus } from '../gen/wardeon/v1/report_pb'

/** What the hub knows of reports is under this key. */
export const REPORTS = ['reports'] as const

/** The hub's own limits. */
export const MAX_REPORTS = 50
export const MAX_NAME = 100

/** What the form holds. */
export interface Values {
  name: string
  dashboard: string
  channel: string
  every: string
  weekday: string
  monthday: string
  /** As a clock shows it, such as 08:00. */
  at: string
  zone: string
}

export const OFTEN = [
  { value: String(Every.DAY), label: 'Every day' },
  { value: String(Every.WEEK), label: 'Every week' },
  { value: String(Every.MONTH), label: 'Every month' },
]

const WEEKDAYS = ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday']
export const DAYS = WEEKDAYS.map((label, i) => ({ value: String(i + 1), label }))
/** Every month has these. */
export const DATES = Array.from({ length: 28 }, (_, i) => ({ value: String(i + 1), label: String(i + 1) }))

/** How far the clocks of the world are ahead of UTC, in minutes. */
const ZONES = [
  ...Array.from({ length: 27 }, (_, i) => (i - 12) * 60),
  -570, -210, -150, 210, 270, 330, 345, 390, 525, 570, 630, 765,
].sort((a, b) => a - b)

/** Such as UTC+5:30. */
export function zoneName(minutes: number): string {
  if (minutes === 0) return 'UTC'
  const [hours, rest] = [Math.floor(Math.abs(minutes) / 60), Math.abs(minutes) % 60]
  return `UTC${minutes < 0 ? '-' : '+'}${hours}${rest === 0 ? '' : `:${String(rest).padStart(2, '0')}`}`
}

/** The zones to choose from, with `held` among them, and which one it is `here`. */
export function zones(held: string, here: number): { value: string; label: string }[] {
  const all = [...new Set([...ZONES, Number(held), here])].sort((a, b) => a - b)
  return all.map((z) => ({ value: String(z), label: z === here ? `${zoneName(z)}, as here now` : zoneName(z) }))
}

/** A time of day as a clock shows it. */
export function clock(minute: number): string {
  return `${String(Math.floor(minute / 60)).padStart(2, '0')}:${String(minute % 60).padStart(2, '0')}`
}

/** The form for `r`, or for a new one of somebody whose clock is `here` minutes ahead of UTC. */
export function valuesOf(r: Report | undefined, here: number): Values {
  const day = String(r?.day || 1)
  return {
    name: r?.name ?? '',
    dashboard: r?.dashboardId ?? '',
    channel: r ? String(r.channelId) : '',
    every: String(r?.every ?? Every.WEEK),
    weekday: r?.every === Every.WEEK ? day : '1',
    monthday: r?.every === Every.MONTH ? day : '1',
    at: clock(r?.minute ?? 480),
    zone: String(r?.zoneMinutes ?? here),
  }
}

/** The minute of the day a clock shows, or `undefined` if it is no time. */
function minuteOf(at: string): number | undefined {
  const [, hours, minutes] = /^([01]\d|2[0-3]):([0-5]\d)/.exec(at) ?? []
  return hours === undefined ? undefined : Number(hours) * 60 + Number(minutes)
}

/** What the hub is asked to store: `before` as the form has it now. */
export function reportOf(v: Values, before: Report | undefined): Report {
  const every = Number(v.every) as Every
  return create(ReportSchema, {
    id: before?.id ?? 0n,
    changedUnixNanos: before?.changedUnixNanos ?? 0n,
    enabled: before?.enabled ?? true,
    name: v.name.trim(),
    dashboardId: v.dashboard,
    channelId: BigInt(v.channel || 0),
    every,
    day: every === Every.WEEK ? Number(v.weekday) : every === Every.MONTH ? Number(v.monthday) : 0,
    minute: minuteOf(v.at) ?? 0,
    zoneMinutes: Number(v.zone),
  })
}

/** What can be chosen, once it is known. */
export interface Choices {
  dashboards: readonly { value: string }[] | undefined
  channels: readonly { value: string }[] | undefined
}

/** Whether what was chosen is not there any more. */
export function isGone(chosen: string, all: readonly { value: string }[] | undefined): boolean {
  return chosen !== '' && all !== undefined && !all.some((c) => c.value === chosen)
}

/** What is missing from the form, by field; the hub says what else is wrong. */
export function problems(v: Values, choices: Choices): Partial<Record<keyof Values, string>> {
  const p: Partial<Record<keyof Values, string>> = {}
  if (v.name.trim() === '') p.name = 'Type a name for it.'
  if (v.dashboard === '') p.dashboard = 'Choose a dashboard.'
  if (v.channel === '') p.channel = 'Choose a channel.'
  if (isGone(v.dashboard, choices.dashboards)) p.dashboard = 'Its dashboard is gone. Choose another one.'
  if (isGone(v.channel, choices.channels)) p.channel = 'Its channel is gone. Choose another one.'
  if (minuteOf(v.at) === undefined) p.at = 'Type a time.'
  return p
}

/** When a report is sent, such as `every Monday at 08:00 (UTC+7)`. */
export function when(r: Pick<Report, 'every' | 'day' | 'minute' | 'zoneMinutes'>): string {
  const day = r.every === Every.WEEK ? `every ${WEEKDAYS[r.day - 1] ?? 'week'}` : r.every === Every.MONTH ? `on day ${r.day} of each month` : 'every day'
  return `${day} at ${clock(r.minute)} (${zoneName(r.zoneMinutes)})`
}

/** What one that is sent so often tells of. */
export function covers(every: string): string {
  return `Each is of the ${{ [Every.WEEK]: 'week', [Every.MONTH]: 'month' }[Number(every)] ?? 'day'} up to then.`
}

/** How a report is doing. */
export function state(s: ReportStatus): { label: string; color: string } {
  if (s.report?.enabled !== true) return { label: 'off', color: 'gray' }
  if (s.problem !== '') return { label: 'failing', color: 'red' }
  return s.sentUnixNanos === 0n ? { label: 'ready', color: 'teal' } : { label: 'working', color: 'teal' }
}
