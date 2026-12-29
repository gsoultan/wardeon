// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { expect, test } from 'bun:test'
import { bytes, count, searchFor, since } from './format'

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
