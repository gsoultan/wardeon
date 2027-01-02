// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { expect, test } from 'bun:test'
import { VulnerabilityFix, VulnerabilityLevel, VulnerableHostState } from '../gen/wardeon/v1/vulnerability_pb'
import { asked, first, LEVEL, likely, remedy, spread, standing, weakChoice } from './vulnerabilities'

test('the address says what is chosen, and anything else in it is left out', () => {
  const all = { show: 'hosts', host: 'web-01', q: 2024, only: 'fixable', least: 'high' }
  expect(weakChoice(all)).toEqual({ show: 'hosts', host: 'web-01', q: '2024', only: 'fixable', least: 'high' })
  expect(weakChoice({ show: 'x', host: '', q: ['a'], only: 'all', least: 'constructor' })).toEqual({})
  expect(weakChoice({ host: 500, least: 3 })).toEqual({ host: '500' })
  expect(weakChoice({ q: 'x'.repeat(200) }).q).toHaveLength(128)
})

test('the hub is asked for what is chosen', () => {
  expect(asked({})).toEqual({ host: '', filter: '', exploited: false, fixable: false, minLevel: VulnerabilityLevel.UNSPECIFIED })
  expect(asked({ host: 'a', q: 'ssl', only: 'exploited', least: 'critical' })).toEqual({ host: 'a', filter: 'ssl', exploited: true, fixable: false, minLevel: VulnerabilityLevel.CRITICAL })
  expect(asked({ only: 'fixable' }).fixable).toBe(true)
})

test('what has no score is not called harmless', () => {
  expect(LEVEL[VulnerabilityLevel.UNSPECIFIED].label).toBe('not rated')
  expect(LEVEL[VulnerabilityLevel.CRITICAL].label).toBe('critical')
})

test('how likely it is used is never rounded up, and is not said if nobody knows', () => {
  expect([0, 0.0004, 0.01, 0.29, 0.9437, 0.9999, 1].map(likely)).toEqual(['—', 'under 1%', '1%', '29%', '94%', '99%', '100%'])
})

test('what to do about it is said for each package', () => {
  const p = { name: 'openssl', fixedVersion: '3.5-2' }
  expect(remedy({ ...p, fix: VulnerabilityFix.UPDATE })).toBe('Update openssl to 3.5-2')
  expect(remedy({ ...p, fix: VulnerabilityFix.RESTART })).toStartWith('Restart the host')
  expect(remedy({ ...p, fix: VulnerabilityFix.PAID })).toBe('Only with paid longer support: openssl 3.5-2')
  for (const fix of [VulnerabilityFix.NONE, VulnerabilityFix.UNSPECIFIED]) expect(remedy({ ...p, fix })).toBe('There is no fix yet')
})

test('where it is and can be fixed is one sentence', () => {
  expect([[1, 0], [1, 1], [3, 0], [3, 2], [3, 3]].map(([h = 0, f = 0]) => spread(h, f))).toEqual([
    'On 1 host, and there is no fix yet.',
    'On 1 host, and it can be fixed there.',
    'On 3 hosts, and there is no fix yet.',
    'On 3 hosts, and it can be fixed on 2.',
    'On 3 hosts, and it can be fixed on all of them.',
  ])
})

test('many names are cut to some', () => {
  expect(first([])).toBe('')
  expect(first(['a', 'b', 'c'])).toBe('a, b, c')
  expect(first(['a', 'b', 'c', 'd', 'e'])).toBe('a, b, c and 2 more')
})

test('a host that was not compared is not called clean', () => {
  const none = { total: 0, exploited: 0, fixable: 0 }
  expect(standing({ ...none, state: VulnerableHostState.COMPARED })).toBe('No known vulnerability')
  expect(standing({ ...none, state: VulnerableHostState.WAITING })).toStartWith('Not compared')
  expect(standing({ ...none, state: VulnerableHostState.NOT_LISTED })).toBe('The list has nothing about its system')
  expect(standing({ state: VulnerableHostState.COMPARED, total: 1, exploited: 0, fixable: 0 })).toBe('1 vulnerability')
  expect(standing({ state: VulnerableHostState.COMPARED, total: 12, exploited: 1, fixable: 3 })).toBe('12 vulnerabilities, attackers use 1, 3 can be fixed')
})
