// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// The countries of addresses, which the hub stores as two letters.

import type { CountryStatus } from '../gen/wardeon/v1/hub_pb'
import type { Event } from '../gen/wardeon/v1/ingest_pb'

const ENDS = '.geo.country_iso_code'
const names = new Intl.DisplayNames(undefined, { type: 'region', fallback: 'none' })

/** Whether the field `name` has a country in it. */
export function isCountry(name: string): boolean {
  return name.endsWith(ENDS)
}

/** The name of the country with the letters `code`, in the reader's language; empty if it has none. */
export function countryOf(code: string): string {
  return /^[A-Za-z]{2}$/.test(code) ? (names.of(code.toUpperCase()) ?? '') : ''
}

/** The country that the latest of `events` says the address `value` is in; empty if none does. */
export function placeOf(events: readonly Pick<Event, 'fields'>[], value: string): string {
  for (const { fields } of events) {
    for (const end of ['source', 'destination']) {
      if (!fields.some((f) => f.name === `${end}.ip` && f.value === value)) continue
      const name = countryOf(fields.find((f) => f.name === `${end}${ENDS}`)?.value ?? '')
      if (name !== '') return name
    }
  }
  return ''
}

/** Of when the list of countries is. */
export function edition(s: Pick<CountryStatus, 'year' | 'month' | 'gotUnixNanos'>): string {
  const at = s.month === 0 ? new Date(Number(s.gotUnixNanos / 1_000_000n)) : new Date(Date.UTC(s.year, s.month - 1, 1))
  return at.toLocaleDateString(undefined, { year: 'numeric', month: 'long', timeZone: 'UTC' })
}
