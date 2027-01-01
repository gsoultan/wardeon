// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { create } from '@bufbuild/protobuf'
import { expect, test } from 'bun:test'
import { Comparison, ExceptionSchema } from '../gen/wardeon/v1/exception_pb'
import { added, changed, EMPTY, exceptionOf, hasEnded, last, lastDay, matching, MAX_CONDITIONS, problems, ruleOf, state, unsaid, until, valuesOf, words, type Values } from './exceptions'

const NOW = new Date(2027, 0, 1, 15, 30)
const nanos = (d: Date) => BigInt(d.getTime()) * 1_000_000n
const IP = { name: 'source.ip', value: '203.0.113.7' }

function form(more: Partial<Values> = {}): Values {
  return { ...valuesOf([IP], [IP], true), reason: 'our scanner', ...more }
}

test('the form begins with what the alert is about, as far as an exception can be about it', () => {
  const host = { name: 'host.name', value: 'web-01' }
  const row = (f: typeof IP) => ({ field: f.name, comparison: Comparison.IS, value: f.value })
  expect(valuesOf([IP, host], [host], true).conditions).toEqual([row(host)])
  expect(valuesOf([{ ...IP, value: '' }], [IP], false).conditions).toEqual([EMPTY])
  const many = Array.from({ length: 9 }, (_, i) => ({ name: `f${i}`, value: 'x' }))
  expect(valuesOf(many, many, false).conditions).toHaveLength(MAX_CONDITIONS)
  expect(valuesOf([IP], [IP], false)).toMatchObject({ isForEvery: false, length: '30', closes: false })
})

test('an exception holds to the end of its last day, wherever the console is', () => {
  expect(until({ length: '7', day: '' }, NOW)).toBe(nanos(new Date(2027, 0, 9)))
  expect(until({ length: 'day', day: '2027-02-28' }, NOW)).toBe(nanos(new Date(2027, 2, 1)))
  expect(until({ length: 'good', day: '2027-02-28' }, NOW)).toBe(0n)
  const end = nanos(new Date(2027, 2, 1))
  expect(lastDay(end)).toBe(new Date(2027, 1, 28).toLocaleDateString())
  expect(last(end)).toBe(nanos(new Date(2027, 1, 28, 23, 59, 59, 999)))
  expect(added(end)).toContain(lastDay(end))
  expect(added(0n)).toContain('until somebody removes it')
})

test('what the hub is asked to add is what the form says', () => {
  const rows = [{ field: 'source.ip', comparison: Comparison.IN_NETWORK, value: '203.0.113.0/24' }]
  const one = exceptionOf(form({ conditions: rows, reason: ' our scanner\n' }), 'a-rule', NOW)
  expect(one).toMatchObject({ ruleId: 'a-rule', reason: 'our scanner', untilUnixNanos: nanos(new Date(2027, 1, 1)) })
  expect(one.conditions).toMatchObject(rows)
  expect(exceptionOf(form({ isForEvery: true }), 'a-rule', NOW).ruleId).toBe('')
})

test('the form says what is missing, by field', () => {
  expect(problems(form(), NOW)).toEqual({})
  const bad = (field: string, comparison: Comparison, value: string) => Object.entries(problems(form({ conditions: [{ field, comparison, value }] }), NOW))
  expect(bad('', Comparison.IS, '')).toEqual([['conditions[0].field', 'Choose a field.'], ['conditions[0].value', 'Type a value.']])
  for (const [comparison, value] of [[Comparison.CONTAINS, 'ab'], [Comparison.STARTS_WITH, '/a'], [Comparison.IN_NETWORK, 'web-01'], [Comparison.IS, 'é'.repeat(129)], [Comparison.IS, '  ']] as const) {
    expect(bad('f', comparison, value).map(([k]) => k)).toEqual(['conditions[0].value'])
  }
  expect(bad('source.ip', Comparison.IS, '203.0.0.0/16')).toEqual([['conditions[0].value', 'This is a network. Choose in network.']])
  for (const [comparison, value] of [[Comparison.IS, 'ab'], [Comparison.IS, '/a/b'], [Comparison.CONTAINS, 'abc'], [Comparison.IN_NETWORK, '2001:db8::/32'], [Comparison.IN_NETWORK, '10.0.0.1']] as const) {
    expect(bad('f', comparison, value)).toEqual([])
  }
  const day = (d: string) => problems(form({ length: 'day', day: d }), NOW).day
  expect([day(''), day('2026-12-31'), day('2037-01-01')]).toEqual(['Choose the last day.', 'This day is over.', 'At most 10 years from now.'])
  expect([day('2027-01-01'), day('2036-12-31')]).toEqual([undefined, undefined])
  expect(Object.keys(problems(form({ reason: ' \n' }), NOW))).toEqual(['reason'])
})

test('an address becomes the network around it and back, and a field comes with its value', () => {
  const fields = [IP, { name: 'host.name', value: 'web-01' }, { name: 'destination.ip', value: '2001:db8::1' }]
  const { IS, CONTAINS, IN_NETWORK } = Comparison
  const ip = { field: 'source.ip', comparison: IS, value: '203.0.113.7' }
  const net = changed(ip, { comparison: IN_NETWORK }, fields)
  expect(net).toEqual({ ...ip, comparison: IN_NETWORK, value: '203.0.113.0/24' })
  expect(changed(net, { comparison: IS }, fields)).toEqual(ip)
  // What somebody typed stays.
  const typed = { ...net, value: '203.0.0.0/16' }
  expect(changed(typed, { comparison: CONTAINS }, fields).value).toBe('203.0.0.0/16')
  const other = changed({ ...ip, value: '198.51.100.9' }, { comparison: IN_NETWORK }, fields)
  expect(other.value).toBe('198.51.100.9')
  expect(changed(other, { comparison: IS }, fields).value).toBe('198.51.100.9')
  expect(changed({ ...ip, value: '203.' }, { comparison: CONTAINS }, fields).value).toBe('203.')
  expect(changed(ip, { field: 'host.name' }, fields)).toEqual({ ...ip, field: 'host.name', value: 'web-01' })
  expect(changed(net, { field: 'destination.ip' }, fields).value).toBe('2001:db8::1')
})

test('what an attacker can make the same is told apart from where it comes from', () => {
  const of = (has: string[], ...said: string[]) => unsaid(said.map((field) => ({ field })), has.map((name) => ({ name })))
  const web = ['source.ip', 'host.name', 'url.path']
  const host = ['host.name', 'user.name']
  expect([of(web, 'url.path'), of(web, 'host.name'), of(web, 'url.path', 'source.ip'), of(web, '')]).toEqual(['address', 'address', undefined, undefined])
  expect([of(host, 'user.name'), of(host, 'user.name', 'host.name')]).toEqual(['host', undefined])
})

test('an exception is named by its rule and found by all that is shown of it', () => {
  const of = (ruleId: string, ruleTitle: string) => create(ExceptionSchema, { ruleId, ruleTitle, by: 'ann', reason: 'Nightly backup', conditions: [{ field: 'host.name', comparison: Comparison.STARTS_WITH, value: 'db-' }] })
  const all = [of('', ''), of('x1', 'A rule'), of('x2', '')]
  expect(all.map(ruleOf)).toEqual(['Every rule', 'A rule', 'Rule x2'])
  expect(all[0]?.conditions.map(words)).toEqual(['host.name starts with db-'])
  expect([' A RULE', 'starts with DB', 'nightly', 'ann', 'every', 'nothing', ''].map((t) => matching(all, t).length)).toEqual([1, 3, 3, 3, 1, 0, 3])
})

test('one that ended says so before anything else is said of it', () => {
  const at = NOW.getTime()
  const of = (end: bigint, problem: string) => state({ untilUnixNanos: end, problem }, at).label
  const end = nanos(NOW)
  expect([0n, end, end + 1_000_000n].map((e) => hasEnded({ untilUnixNanos: e }, at))).toEqual([false, true, false])
  expect([of(0n, ''), of(end + 1_000_000n, ''), of(end, ''), of(end, 'gone'), of(0n, 'gone')]).toEqual(['in force', 'in force', 'ended', 'ended', 'not used'])
})
