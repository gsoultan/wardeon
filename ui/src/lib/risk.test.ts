// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { expect, test } from 'bun:test'
import { adds, eventsOf, kindOf, riskChoice, unlisted } from './risk'

test('an address says what is listed, and nothing else gets in', () => {
  expect(riskChoice({ of: 'accounts', q: 'ann', x: 1 })).toEqual({ of: 'accounts', q: 'ann' })
  expect(riskChoice({ of: 'hosts', q: 500 })).toEqual({ q: '500' })
  expect(riskChoice({ of: 'toString', q: {} })).toEqual({})
  expect([kindOf('hosts'), kindOf('accounts'), kindOf('toString'), kindOf('')]).toEqual(['hosts', 'accounts', undefined, undefined])
})

test('a name that an attacker chose is looked for and nothing more', () => {
  expect(eventsOf('hosts', 'web-01')).toBe('host.name = "web-01" or agent.name = "web-01"')
  expect(eventsOf('accounts', 'x" or level>=info')).toBe('user.name = "x\\" or level>=info" or user.audit.name = "x\\" or level>=info"')
  expect(eventsOf('accounts', '1000')).toBe('user.name = 1000 or user.audit.name = 1000')
})

test('what a rule adds is told in points and alerts', () => {
  expect(adds({ points: 1, alerts: 1 })).toBe('1 point from 1 alert')
  expect(adds({ points: 23, alerts: 1200 })).toBe(`23 points from ${(1200).toLocaleString()} alerts`)
  expect([unlisted({ moreReasons: 0 }), unlisted({ moreReasons: 1 }), unlisted({ moreReasons: 4 })]).toEqual(['', 'and 1 more rule', 'and 4 more rules'])
})
