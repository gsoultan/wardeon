// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { describe, expect, test } from 'bun:test'
import { Role } from '../gen/wardeon/v1/access_pb'
import { ActionKind, ActionState } from '../gen/wardeon/v1/response_pb'
import { allows, asker, awayOf, canAsk, choices, firstKind, hostsFor, isAlone, knownOf, length, order, problems, requestOf, stopOf, valuesOf } from './responses'

const WEB = { host: 'web-01', able: [ActionKind.BLOCK_ADDRESS, ActionKind.LOCK_ACCOUNT], online: true }
const DB = { host: 'db-01', able: [ActionKind.BLOCK_ADDRESS], online: false }

describe('the hosts', () => {
  test('are offered only for what they allow', () => {
    expect(hostsFor(ActionKind.BLOCK_ADDRESS, [WEB, DB])).toEqual(['web-01', 'db-01'])
    expect(hostsFor(ActionKind.LOCK_ACCOUNT, [WEB, DB])).toEqual(['web-01'])
    expect(hostsFor(ActionKind.ISOLATE_HOST, [WEB, DB])).toEqual([])
    expect([canAsk([WEB]), canAsk([{ able: [ActionKind.STOP_PROCESS] }]), canAsk([])]).toEqual([true, false, false])
  })
  test('say what they allow, and when nobody is there to do it', () => {
    expect([allows(WEB), allows(DB)]).toEqual(['web-01 (blocking, locking accounts)', 'db-01 (blocking; its agent is away)'])
    expect(allows({ ...WEB, able: [1, 2, 3, 4] })).toBe('web-01 (all)')
    expect(awayOf(['web-01', 'db-01', 'gone-01'], [WEB, DB])).toEqual(['db-01'])
  })
})

describe('an alert', () => {
  const alert = (about: [string, string][], matched: [string, string][] = []) => ({ title: 'SSH passwords being guessed', senders: ['web-01', 'gone-01'], about: about.map(([name, value]) => ({ name, value })), matched: matched.map(([field, value]) => ({ field, value, test: '' })) }) as never
  test('gives the address, the account and the hosts that allow it', () => {
    expect(knownOf(alert([['source.ip', '203.0.113.9']], [['user.name', 'bob']]), [WEB, DB])).toEqual({ kind: 'block', address: '203.0.113.9', account: 'bob', hosts: ['web-01'], reason: 'SSH passwords being guessed' })
    expect(knownOf(alert([['user.name', 'bob'], ['source.ip', '']]), [WEB, DB]).kind).toBe('lock')
    expect(knownOf(alert([['source.ip', '203.0.113.9'], ['user.name', 'bob']]), [{ host: 'web-01', able: [ActionKind.LOCK_ACCOUNT] }]).kind).toBe('lock')
    expect(firstKind([{ host: 'web-01', able: [ActionKind.STOP_PROCESS, ActionKind.ISOLATE_HOST] }])).toBe('isolate')
    expect(knownOf(alert([]), [DB])).toMatchObject({ kind: 'block', hosts: [], address: '' })
  })
})

test('a process is named by when it began too', () => {
  expect(stopOf('web-01', { name: 'nc', pid: 812, startedUnixNanos: 5n }, ' why ')).toMatchObject({ hosts: ['web-01'], target: 'nc', pid: 812, startedUnixNanos: 5n, minutes: 0, reason: 'why', kind: ActionKind.STOP_PROCESS })
})

describe('the form', () => {
  const good = valuesOf({ address: '203.0.113.9', hosts: ['web-01'], reason: 'It guesses passwords' })
  test('asks for what its kind needs and nothing else', () => {
    expect(problems(good)).toEqual({})
    expect(Object.keys(problems(valuesOf({})))).toEqual(['address', 'hosts', 'reason'])
    expect(Object.keys(problems({ ...good, kind: 'lock' }))).toEqual(['account'])
    expect(problems({ ...good, kind: 'isolate', address: '' })).toEqual({})
  })
  test.each(['203.0.113.0/24', 'example.com', 'abc', ''])('takes %p for no address', (address) => {
    expect(problems({ ...good, address }).address).toBeDefined()
  })
  test.each(['2001:db8::9', ' 203.0.113.9 '])('takes %p for one', (address) => {
    expect(problems({ ...good, address })).toEqual({})
  })
  test('sends only what its kind is about', () => {
    const all = { ...good, account: 'bob', minutes: '60' }
    const asked = (kind: 'block' | 'lock' | 'isolate') => requestOf({ ...all, kind }, 7n)
    expect(asked('block')).toMatchObject({ kind: ActionKind.BLOCK_ADDRESS, target: '203.0.113.9', minutes: 60, alertId: 7n, hosts: ['web-01'] })
    expect(asked('lock').target).toBe('bob')
    expect(asked('isolate').target).toBe('')
  })
})

describe('who may do what', () => {
  test('an analyst blocks alone and asks for the rest', () => {
    expect(isAlone(ActionKind.BLOCK_ADDRESS, Role.ANALYST)).toBe(true)
    expect(isAlone(ActionKind.ISOLATE_HOST, Role.ANALYST)).toBe(false)
    expect(isAlone(ActionKind.ISOLATE_HOST, Role.ADMIN)).toBe(true)
    expect(isAlone(ActionKind.BLOCK_ADDRESS, Role.VIEWER)).toBe(false)
  })
  test('what is offered is what the hub lets them', () => {
    const block = (state: ActionState) => ({ kind: ActionKind.BLOCK_ADDRESS, state })
    const lock = (state: ActionState) => ({ kind: ActionKind.LOCK_ACCOUNT, state })
    expect(choices(lock(ActionState.WAITING), Role.ADMIN)).toEqual(['decide'])
    expect(choices(lock(ActionState.WAITING), Role.ANALYST)).toEqual(['take back'])
    expect(choices(lock(ActionState.IN_FORCE), Role.ANALYST)).toEqual([])
    expect(choices(block(ActionState.IN_FORCE), Role.ANALYST)).toEqual(['undo'])
    expect(choices(block(ActionState.ASKED), Role.ADMIN)).toEqual(['take back'])
    expect(choices(block(ActionState.IN_FORCE), Role.VIEWER)).toEqual([])
    for (const over of [ActionState.DONE, ActionState.ENDED, ActionState.FAILED, ActionState.DROPPED, ActionState.DECLINED]) expect(choices(block(over), Role.ADMIN)).toEqual([])
  })
})

test('an action is worded with what it is about', () => {
  expect(order({ kind: ActionKind.STOP_PROCESS, target: 'nc', pid: 812, host: 'web-01' })).toBe('Stop nc (812)')
  expect(order({ kind: ActionKind.ISOLATE_HOST, target: '', pid: 0, host: 'web-01' })).toBe('Cut web-01 off')
  expect([0, 1, 45, 60, 90, 1440, 10080].map(length)).toEqual(['', '1 minute', '45 minutes', '1 hour', '90 minutes', '1 day', '7 days'])
})

test('says who asked, a person or a playbook', () => {
  expect([asker({ askedBy: 'ann', playbook: '' }), asker({ askedBy: '', playbook: 'Guessers' })]).toEqual(['ann', 'the playbook Guessers'])
})
