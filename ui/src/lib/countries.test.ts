// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { expect, test } from 'bun:test'
import { create } from '@bufbuild/protobuf'
import { EventSchema } from '../gen/wardeon/v1/ingest_pb'
import { countryOf, edition, isCountry, placeOf } from './countries'

test('a country has its name, and what is none has none', () => {
  expect(countryOf('NL')).toBe('Netherlands')
  expect(countryOf('nl')).toBe('Netherlands')
  for (const code of ['', 'N', 'NLD', '<b', 'QQ']) expect(countryOf(code)).toBe('')
  expect(isCountry('source.geo.country_iso_code')).toBe(true)
  expect(isCountry('source.ip')).toBe(false)
})

test('an address is where its own side of an event says', () => {
  const fields = (f: Record<string, string>) => create(EventSchema, { fields: Object.entries(f).map(([name, value]) => ({ name, value })) })
  const events = [
    fields({ 'source.ip': '192.0.2.1' }),
    fields({ 'source.ip': '192.0.2.1', 'source.geo.country_iso_code': 'NL', 'destination.ip': '198.51.100.1', 'destination.geo.country_iso_code': 'US' }),
  ]
  expect(placeOf(events, '192.0.2.1')).toBe('Netherlands')
  expect(placeOf(events, '198.51.100.1')).toBe('United States')
  expect(placeOf(events, '203.0.113.1')).toBe('')
})

test('a list is of a month, or of when it came', () => {
  expect(edition({ year: 2027, month: 1, gotUnixNanos: 0n })).toBe('January 2027')
  expect(edition({ year: 0, month: 0, gotUnixNanos: 1_798_000_000n * 1_000_000_000n })).toBe('December 2026')
})
