// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { expect, test } from 'bun:test'
import { colours, marks, runs, span, times } from './charts'

const HOUR = 3_600_000
/** Midnight where the tests run. */
const DAY = new Date(2026, 5, 10).getTime()

test('an axis has round numbers, a few of them, and reaches the largest', () => {
  expect(marks(0)).toEqual([0, 1])
  expect(marks(1)).toEqual([0, 1])
  expect(marks(3)).toEqual([0, 1, 2, 3])
  expect(marks(7)).toEqual([0, 2, 4, 6, 8])
  expect(marks(100)).toEqual([0, 50, 100])
  expect(marks(0.3)).toEqual([0, 0.1, 0.2, 0.3])
  for (const most of [1, 2, 5, 9, 11, 99, 101, 1234, 987_654, 3.7e9]) {
    const all = marks(most)
    expect(all.at(-1)).toBeGreaterThanOrEqual(most)
    expect(all.at(-2)).toBeLessThan(most)
    expect(all.length).toBeLessThanOrEqual(7)
  }
})

test('bytes are marked at a round number of KiB', () => {
  expect(marks(3000, true)).toEqual([0, 1024, 2048, 3072])
})

test('a time is written where an hour or a day begins', () => {
  const half = times(DAY + 13.5 * HOUR, HOUR / 2, 48, 8)
  expect(half.map((m) => m.step)).toEqual([3, 9, 15, 21, 27, 33, 39, 45])
  const week = times(DAY, 3 * HOUR, 56, 8)
  expect(week.map((m) => m.step)).toEqual([0, 8, 16, 24, 32, 40, 48])
  expect(times(DAY, 24 * HOUR, 30, 5).length).toBeLessThanOrEqual(6)
  expect(times(DAY, HOUR, 24, 1).length).toBeLessThanOrEqual(2)
})

test('a step is told from its beginning to its end, or as its day', () => {
  expect(span(DAY, HOUR, 2)).toContain(new Date(DAY + 3 * HOUR).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' }))
  expect(span(DAY, 24 * HOUR, 1)).toContain('11')
})

test('what stays keeps its colour, and no two have the same', () => {
  const first = colours(new Map(), ['a', 'b', 'c'])
  expect([...first]).toEqual([['a', 0], ['b', 1], ['c', 2]])
  const next = colours(first, ['d', 'c', 'a'])
  expect(next.get('c')).toBe(2)
  expect(next.get('a')).toBe(0)
  expect(next.get('d')).toBe(1)
  // The same again is the same object, so that nothing is drawn twice for it.
  expect(colours(next, ['a', 'c', 'd'])).toBe(next)
})

test('a line stops where there is no number', () => {
  expect(runs([NaN, 1, 2, NaN, 0, NaN])).toEqual([[1, 2], [4]])
  expect(runs([1, 2])).toEqual([[0, 1]])
  expect(runs([NaN])).toEqual([])
})
