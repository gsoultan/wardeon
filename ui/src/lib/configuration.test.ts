// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { expect, test } from 'bun:test'
import { CheckState } from '../gen/wardeon/v1/configuration_pb'
import { asked, changesOn, checkChoice, failing, found, lines, others, score, spread, standing } from './configuration'

test('the address says what is chosen, and anything else in it is left out', () => {
  expect(checkChoice({ show: 'hosts', host: 'web-01', q: 22, only: 'failed' })).toEqual({ show: 'hosts', host: 'web-01', q: '22', only: 'failed' })
  expect(checkChoice({ show: 'x', host: '', q: ['a'], only: 'constructor' })).toEqual({})
  expect(checkChoice({ q: 'x'.repeat(200) }).q).toHaveLength(128)
})

test('the hub is asked for what is chosen', () => {
  expect(asked({})).toEqual({ host: '', filter: '', state: CheckState.UNSPECIFIED })
  expect(asked({ host: 'a', q: 'ssh', only: 'accepted' })).toEqual({ host: 'a', filter: 'ssh', state: CheckState.ACCEPTED })
})

const none = { setting: 'sudo.pty', value: '', unset: false, file: '', only: '', unread: false }

test('what was found says what is set, for whom and where', () => {
  expect(found({ ...none, value: 'yes', only: 'deploy', file: '/etc/sudoers' })).toBe('sudo.pty is yes for deploy in /etc/sudoers')
  expect(found(none)).toBe('sudo.pty is empty')
  expect(found({ ...none, unset: true })).toBe('sudo.pty is not there')
  expect(found({ ...none, unset: true, value: 'no' })).toBe('sudo.pty is not set, which means no')
  expect(found({ ...none, unread: true, file: '/etc/sudoers' })).toBe('sudo.pty could not be read in /etc/sudoers')
})

test('what is left out of the findings is counted', () => {
  const one = { ...none, value: 'no' } as Parameters<typeof lines>[0]['found'][number]
  expect(lines({ found: [one], more: 0 })).toEqual(['sudo.pty is no'])
  expect(lines({ found: [one], more: 3 })).toEqual(['sudo.pty is no', 'and 3 more'])
})

test('how the hosts do in a check is one sentence', () => {
  const c = { passed: 0, failed: 0, unknown: 0, accepted: 0 }
  expect(spread(c)).toBe('It is about none of the hosts there are.')
  expect(spread({ ...c, passed: 3 })).toBe('It fails on no host: passes on 3.')
  expect(spread({ ...c, failed: 1 })).toBe('It fails on 1 host.')
  expect(spread({ passed: 3, failed: 2, unknown: 1, accepted: 4 })).toBe('It fails on 2 hosts, passes on 3, accepted on 4, not known on 1.')
  expect(others(c)).toBe('')
  expect([failing(c), failing({ ...c, passed: 1 }), failing({ ...c, failed: 2 })]).toEqual(['—', '0', '2'])
})

test('a host that told nothing is not called well set up', () => {
  const h = { toldUnixNanos: 1n, passed: 0, failed: 0, critical: 0, high: 0, unknown: 0, accepted: 0 }
  expect(standing({ ...h, toldUnixNanos: 0n })).toStartWith('Its agent has not told')
  expect(standing(h)).toBe('No check is about it')
  expect(standing({ ...h, passed: 41 })).toBe('No check fails')
  expect(standing({ ...h, unknown: 3, accepted: 2 })).toBe('No check fails, 2 accepted, 3 not known')
  expect(standing({ ...h, passed: 41, failed: 1 })).toBe('1 check fails')
  expect(standing({ ...h, passed: 41, failed: 12, critical: 1, high: 3 })).toBe('12 checks fail, 1 critical, 3 high')
  expect([score(h), score({ passed: 41, failed: 12 })]).toEqual(['—', '41 of 53'])
})

test('a host with any name is looked for as it is called', () => {
  expect(changesOn('a" or 1')).toBe('source = "wardeon.configuration" and host.name = "a\\" or 1"')
})
