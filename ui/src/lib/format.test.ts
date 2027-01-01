// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { expect, test } from 'bun:test'
import { ago, bytes, count, searchFor, sentence, since } from './format'

test('how long ago is said in the largest unit that fits', () => {
  const now = 1_000_000_000_000
  const said = (s: number) => ago(BigInt(now - s * 1000) * 1_000_000n, now)
  expect([0, 59, 60, 150, 3600, 86_399, 200_000].map(said)).toEqual([
    'less than a minute ago', 'less than a minute ago', '1 minute ago', '2 minutes ago', '1 hour ago', '23 hours ago', '2 days ago',
  ])
  // The hub's clock may be ahead of this one.
  expect(said(-30)).toBe('less than a minute ago')
})

test('a search for a clicked value cannot be anything but that value', () => {
  expect(searchFor('source.ip', '203.0.113.7')).toBe('source.ip = "203.0.113.7"')
  expect(searchFor('user.name', 'x" or level >= low or "')).toBe('user.name = "x\\" or level >= low or \\""')
  expect(searchFor('user.name', 'a\\')).toBe('user.name = "a\\\\"')
  expect(searchFor('user.name', 'a\nb')).toBe('user.name = "a\\x0ab"')
  expect(searchFor('a = 1 or b', 'x')).toBe('"a = 1 or b" = "x"')
  expect(searchFor('level', 'x')).toBe('"level" = "x"')
})

test('values the hub stores as numbers and booleans are searched as such', () => {
  expect(searchFor('http.response.status_code', '404')).toBe('http.response.status_code = 404')
  expect(searchFor('x', '-1.5')).toBe('x = -1.5')
  expect(searchFor('x', '9223372036854775807')).toBe('x = 9223372036854775807')
  expect(searchFor('x', '9223372036854775808')).toBe('x = "9223372036854775808"')
  expect(searchFor('x', 'true')).toBe('x = true')
  // These would not print back as they came, so the hub keeps them as text.
  for (const text of ['007', '1.10', '-0', '1e5', 'TRUE', '']) {
    expect(searchFor('x', text)).toBe(`x = "${text}"`)
  }
})

test('numbers read as a person would write them', () => {
  expect(count(1n, 'event')).toBe('1 event')
  expect(count(0, 'event')).toBe('0 events')
  expect(bytes(0n)).toBe('0 B')
  expect(bytes(1536n)).toBe('1.5 KiB')
  expect(bytes(5n << 30n)).toBe('5.0 GiB')
  expect(since('1h', 3_600_000)).toBe(0n)
})

test('what the hub says of a failure ends once', () => {
  expect(sentence('a name is 1 to 60 characters')).toBe('A name is 1 to 60 characters.')
  expect(sentence('connection refused (os error 111)')).toBe('Connection refused.')
  expect(sentence('Telegram says "slow down"')).toBe('Telegram says "slow down".')
  expect(sentence('not taken for a@example.com: 550 Who is that?')).toBe('Not taken for a@example.com: 550 Who is that?')
})
