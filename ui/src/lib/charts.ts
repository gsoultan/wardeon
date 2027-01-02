// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// The arithmetic of a chart over time: its axes, and which colour is whose.

const SECOND = 1000
const MINUTE = 60 * SECOND
const HOUR = 60 * MINUTE
const DAY = 24 * HOUR

/** The colours of a chart, in the order they are given out. Written out: Tailwind leaves out what it does not find. */
export const SERIES = ['var(--color-series-1)', 'var(--color-series-2)', 'var(--color-series-3)', 'var(--color-series-4)', 'var(--color-series-5)', 'var(--color-series-6)']
/** All that has no colour of its own. */
export const REST = 'var(--color-series-rest)'

/** Where the lines of an axis from 0 to at least `most` are; of bytes, at a round number of KiB and so on. */
export function marks(most: number, isBytes = false): number[] {
  if (!(most > 0)) return [0, 1]
  const unit = isBytes ? 1024 ** Math.max(0, Math.floor(Math.log(most) / Math.log(1024))) : 1
  const rough = most / unit / 4
  const power = 10 ** Math.floor(Math.log10(rough))
  const step = ([1, 2, 5, 10].find((n) => n * power >= rough * 0.999) ?? 10) * power
  const each = most <= 4 && Number.isInteger(most) ? 1 : step * unit
  const n = Math.ceil(most / each - 1e-9)
  return Array.from({ length: n + 1 }, (_, i) => Number((i * each).toPrecision(12)))
}

const BETWEEN = [5 * MINUTE, 10 * MINUTE, 15 * MINUTE, 30 * MINUTE, HOUR, 2 * HOUR, 3 * HOUR, 6 * HOUR, 12 * HOUR, DAY, 2 * DAY, 7 * DAY, 14 * DAY, 30 * DAY, 90 * DAY, 365 * DAY]

/** The time as a clock on the wall would count it, so that a day begins at a multiple of one. */
function local(at: number): number {
  return at - new Date(at).getTimezoneOffset() * MINUTE
}

export interface Mark {
  /** The step it stands at the beginning of. */
  step: number
  label: string
}

/** What is written under steps of `each` from `first` on, all in milliseconds: at most `most`. */
export function times(first: number, each: number, count: number, most: number): Mark[] {
  const between = BETWEEN.find((b) => b >= each && (each * count) / b <= most) ?? each * Math.ceil(count / Math.max(1, most))
  const write = between < DAY
    ? (d: Date) => d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' })
    : (d: Date) => d.toLocaleDateString(undefined, { day: 'numeric', month: 'short' })
  const found: Mark[] = []
  for (let i = 0; i < count; i += 1) {
    const at = first + i * each
    // The day it crosses into, even where clocks went back an hour.
    const isNew = i === 0 ? local(at) % between === 0 : Math.floor(local(at) / between) !== Math.floor(local(at - each) / between)
    if (isNew) found.push({ step: i, label: write(new Date(at)) })
  }
  return found
}

/** When a step is, in words. */
export function span(first: number, each: number, step: number): string {
  const [from, to] = [new Date(first + step * each), new Date(first + (step + 1) * each)]
  const day: Intl.DateTimeFormatOptions = { day: 'numeric', month: 'short' }
  const clock: Intl.DateTimeFormatOptions = { hour: '2-digit', minute: '2-digit' }
  if (each >= DAY) {
    const last = new Date(to.getTime() - HOUR)
    return each === DAY ? from.toLocaleDateString(undefined, { weekday: 'short', ...day }) : `${from.toLocaleDateString(undefined, day)} – ${last.toLocaleDateString(undefined, day)}`
  }
  return `${from.toLocaleDateString(undefined, day)}, ${from.toLocaleTimeString(undefined, clock)} – ${to.toLocaleTimeString(undefined, clock)}`
}

/**
 * Which colour each of `values` has. One that had a colour in `before` keeps
 * it, so that a chart asked for again does not repaint what stays.
 */
export function colours(before: ReadonlyMap<string, number>, values: readonly string[]): ReadonlyMap<string, number> {
  const kept = values.filter((v) => before.has(v))
  const taken = new Set(kept.map((v) => before.get(v)))
  const free = values.map((_, i) => i).concat(SERIES.map((_, i) => i)).filter((i, at, all) => !taken.has(i) && all.indexOf(i) === at)
  const found = new Map(kept.map((v) => [v, before.get(v) ?? 0]))
  for (const v of values) if (!found.has(v)) found.set(v, free.shift() ?? 0)
  return found.size === before.size && values.every((v) => before.get(v) === found.get(v)) ? before : found
}

/** The steps that have a number, each run of them without a gap. */
export function runs(steps: readonly number[]): number[][] {
  const found: number[][] = []
  steps.forEach((n, i) => {
    if (Number.isNaN(n)) return
    if (i > 0 && found.length > 0 && !Number.isNaN(steps[i - 1])) found.at(-1)?.push(i)
    else found.push([i])
  })
  return found
}
