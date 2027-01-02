// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { create } from '@bufbuild/protobuf'
import { expect, test } from 'bun:test'
import { TechniqueSchema, type Technique } from '../gen/wardeon/v1/detection_pb'
import { columns, covered, nameOf, pageOf, partsOf, TACTICS, techniqueOf, titleOf, watching } from './attack'

const one = (id: string, running = 0, idle = 0, alerts = 0): Technique => create(TechniqueSchema, { id, running, idle, alerts })

test('every technique under a tactic has a name, and every name a tactic', () => {
  const all = new Set(TACTICS.flatMap((t) => t.techniques))
  expect([...all].filter((id) => nameOf(id) === '')).toEqual([])
  expect(all.size).toBe(covered([])[1])
  expect(TACTICS).toHaveLength(15)
})

test('a technique is called by its name, and a part by that of the whole', () => {
  expect(titleOf('T1110.001')).toBe('T1110.001 Brute Force')
  expect(titleOf('T9999')).toBe('T9999')
  expect(nameOf('constructor')).toBe('')
  expect(pageOf('T1110.001')).toBe('https://attack.mitre.org/techniques/T1110/001/')
})

test('the map shows what is asked for, and what ATT&CK does not list apart', () => {
  const found = [one('T1110', 2), one('T1110.001', 1), one('T1078', 0, 1, 3), one('T9999', 1)]
  const ids = (only: Parameters<typeof columns>[1]) => new Set(columns(found, only).flatMap((c) => c.cells.map((t) => t.id)))
  expect(ids('all').size).toBe(228)
  expect(ids('watched')).toEqual(new Set(['T1110', 'T9999']))
  expect(ids('blind').has('T1078')).toBe(true)
  expect(ids('seen')).toEqual(new Set(['T1078']))
  expect(columns(found, 'watched').at(-1)).toMatchObject({ id: 'other', cells: [{ id: 'T9999' }] })
  expect(covered(found)[0]).toBe(1)
  expect(partsOf(found, 'T1110').map((t) => t.id)).toEqual(['T1110.001'])
})

test('rules that do not run are told apart', () => {
  expect([undefined, one('T1', 1), one('T1', 0, 2), one('T1', 3, 1)].map(watching)).toEqual(['no rule', '1 rule', '2 rules, not running', '3 rules, 1 more not running'])
})

test('only a technique is taken from the address', () => {
  expect(techniqueOf('t1110.001')).toEqual({ technique: 'T1110.001' })
  for (const odd of ['T11', 'T1110 OR 1', 1110, undefined, {}]) expect(techniqueOf(odd)).toEqual({})
})
