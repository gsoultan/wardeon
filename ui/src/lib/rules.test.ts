// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { create } from '@bufbuild/protobuf'
import { expect, test } from 'bun:test'
import { TryRuleResponseSchema } from '../gen/wardeon/v1/rule_pb'
import { blank, copied, MAX_TEXT_BYTES, newId, oneOf, outcome, textProblem } from './rules'

test('a new rule gets an id like the others, and no two the same', () => {
  const ids = Array.from({ length: 50 }, newId)
  for (const id of ids) expect(id).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/)
  expect(new Set(ids).size).toBe(50)
})

test('a copy has an id of its own and is the same otherwise', () => {
  expect(copied(blank('old'), 'new')).toBe(blank('new'))
  expect(copied('title: x\nid: a\ndetection:\n  s:\n    id: 5\n', '$&')).toBe('title: x\nid: $&\ndetection:\n  s:\n    id: 5\n')
  expect(copied('title: x\n', 'new')).toBe('id: new\ntitle: x\n')
})

test('a rule is called by where it is from', () => {
  expect(oneOf('built in')).toBe('the one that came with Wardeon')
  expect(oneOf('mine.yml')).toBe('the one from mine.yml')
})

test('what cannot be a rule is told before it is sent', () => {
  expect(textProblem(' \n')).toBe('Write the rule.')
  expect(textProblem('é'.repeat(MAX_TEXT_BYTES / 2))).toBeUndefined()
  expect(textProblem('é'.repeat(MAX_TEXT_BYTES / 2 + 1))).toContain('too long')
})

test('a trial says what it was held against', () => {
  const of = (looked: bigint, matches: bigint) => outcome(create(TryRuleResponseSchema, { looked, matches }))
  expect(of(0n, 0n)).toContain('No events')
  expect(of(5n, 0n)).toBe('It matches nothing in 5 stored events.')
  expect(of(1n, 1n)).toBe('It matches 1 time in 1 stored event.')
})
