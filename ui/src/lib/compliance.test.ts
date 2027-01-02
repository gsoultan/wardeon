// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { create } from '@bufbuild/protobuf'
import { expect, test } from 'bun:test'
import { CheckEvidenceSchema, Holding, RequirementSchema } from '../gen/wardeon/v1/compliance_pb'
import { areas, frameworkChoice, hosts, named, sorted, standing, watched } from './compliance'

const check = (id: string, [passed, failed, unknown, accepted]: [number, number, number, number]) => create(CheckEvidenceSchema, { id, title: id.toUpperCase(), passed, failed, unknown, accepted })

test('an address says what is shown, and nothing else gets in', () => {
  expect(frameworkChoice({ q: 'web', only: 'fails', x: 1 })).toEqual({ q: 'web', only: 'fails' })
  expect(frameworkChoice({ q: 500, only: 'toString' })).toEqual({ q: '500' })
  expect(frameworkChoice({ q: {}, only: ['fails'] })).toEqual({})
})

test('requirements stand under what they are about, in the order of the framework', () => {
  const all = ([['1', 'A', Holding.FAILS], ['2', 'A', Holding.HOLDS], ['3', 'B', Holding.HOLDS], ['4', 'A', Holding.HOLDS]] as const).map(([id, area, state]) => create(RequirementSchema, { id, area, state }))
  const ids = (only?: 'fails' | 'holds' | 'unknown') => areas(all, only).map((a) => [a.name, a.all.map((r) => r.id).join()])
  expect(ids()).toEqual([['A', '1,2,4'], ['B', '3']])
  expect(ids('holds')).toEqual([['A', '2,4'], ['B', '3']])
  expect(ids('unknown')).toEqual([])
})

test('a framework is summed up without a word of complying', () => {
  expect(standing({ fails: 1, unknown: 2, holds: 29 })).toBe('Of 32 requirements that Wardeon can see something of, 1 fails, 2 are not known, 29 hold.')
  expect(standing({ fails: 2, unknown: 0, holds: 1 })).toBe('Of 3 requirements that Wardeon can see something of, 2 fail, 1 holds.')
})

test('a check somebody has to look at is not among those that pass', () => {
  const all = [check('a', [3, 1, 0, 0]), check('b', [3, 0, 1, 0]), check('c', [3, 0, 0, 1]), check('d', [4, 0, 0, 0]), check('e', [0, 0, 0, 0])]
  const { open, good, none } = sorted(all)
  expect([open, good, none].map((l) => l.map((c) => c.id).join())).toEqual(['a,b,c', 'd', 'e'])
  expect(hosts(all[0]!)).toBe('passes on 3 hosts')
  expect(hosts(check('f', [0, 0, 2, 1]))).toBe('not known on 2 hosts, accepted on 1 host')
  expect(named(all.slice(0, 2))).toBe('A; B')
  expect(named(all, 2)).toBe('A; B; and 3 more')
})

test('a rule that does not run is not counted as one that looks', () => {
  expect(watched({ running: 2, idle: 0 })).toBe('2 rules look for this')
  expect(watched({ running: 1, idle: 1 })).toBe('1 rule looks for this, 1 does not run')
  expect(watched({ running: 0, idle: 2 })).toBe('No rule that looks for this runs')
  expect(watched({ running: 0, idle: 0 })).toBe('No rule looks for this')
})
