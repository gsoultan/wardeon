// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { describe, expect, test } from 'bun:test'
import { holds, KNOWN, listOf, problems, rhythms, sourceOf, state, valuesOf } from './threats'

const web = { ...valuesOf(undefined, ''), name: ' Gangs ', url: ' https://a.example/list?key=1 ' }
const here = { ...web, from: 'here' as const, entries: '203.0.113.7 # seen\n' }

describe('the form', () => {
  test('asks the hub for one or the other', () => {
    expect(listOf(web, 0n, true)).toMatchObject({ id: 0n, name: 'Gangs', enabled: true, isWeb: true, url: 'https://a.example/list?key=1', hours: 24, entries: '' })
    expect(listOf(here, 7n, false)).toMatchObject({ id: 7n, enabled: false, isWeb: false, url: '', hours: 0, entries: '203.0.113.7 # seen\n' })
  })
  test('gives back what it was given', () => {
    expect(valuesOf(listOf(here, 7n, true), 'x')).toMatchObject({ from: 'here', name: 'Gangs', entries: 'x' })
    expect(valuesOf(listOf({ ...web, hours: '6' }, 7n, true), '')).toMatchObject({ from: 'web', url: '', hours: '6' })
  })
  test('says what is missing', () => {
    expect(problems(web, undefined)).toEqual({})
    expect(problems(here, undefined)).toEqual({})
    expect(Object.keys(problems({ ...web, name: ' ', url: '' }, undefined))).toEqual(['name', 'url'])
    expect(Object.keys(problems({ ...web, url: 'a.example' }, undefined))).toEqual(['url'])
    expect(Object.keys(problems({ ...here, entries: '\n' }, undefined))).toEqual(['entries'])
  })
  test('keeps an address that is not typed again, unless there is none', () => {
    expect(problems({ ...web, url: '' }, listOf(web, 7n, true))).toEqual({})
    expect(problems({ ...web, url: '' }, listOf(here, 7n, true)).url).toBeDefined()
  })
  test('offers how often it is now', () => {
    expect(rhythms('24')).toHaveLength(4)
    expect(rhythms('12').at(-1)).toEqual({ value: '12', label: 'Every 12 hours' })
  })
  test('takes every list it offers', () => {
    for (const k of KNOWN) {
      expect(problems({ ...web, name: k.name, url: k.url, hours: String(k.hours) }, undefined)).toEqual({})
      expect(rhythms(String(k.hours))).toHaveLength(4)
    }
  })
})

describe('the words for a list', () => {
  const list = listOf(web, 7n, true)
  const good = { list, problem: '', isGetting: false, gotUnixNanos: 1n }
  test('say how it is', () => {
    expect(state(good).label).toBe('on')
    expect(state({ ...good, isGetting: true, problem: 'x' }).label).toBe('getting it')
    expect(state({ ...good, problem: 'x' }).label).toBe('failing')
    expect(state({ ...good, gotUnixNanos: 0n }).label).toBe('waiting')
    expect(state({ ...good, list: listOf(here, 7n, true), gotUnixNanos: 0n }).label).toBe('on')
    expect(state({ ...good, list: listOf(web, 7n, false), problem: 'x' }).label).toBe('off')
  })
  test('say where it is from and what is on it', () => {
    expect(sourceOf({ list, origin: 'https://a.example' })).toBe('Once a day from a.example.')
    expect(sourceOf({ list: listOf(here, 7n, true), origin: '' })).toBe('Written here.')
    expect(holds({ networks: 1, names: 2000, hashes: 0 })).toBe(`1 address or network, ${(2000).toLocaleString()} domains`)
    expect(holds({ networks: 0, names: 0, hashes: 0 })).toBe('nothing')
  })
})
