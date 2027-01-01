// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { describe, expect, test } from 'bun:test'
import { PlaybookScope } from '../gen/wardeon/v1/playbook_pb'
import { ActionKind } from '../gen/wardeon/v1/response_pb'
import { does, followed, lengths, outcome, playbookOf, problems, rulesOf, state, trialOf, valuesOf } from './playbooks'

const good = { ...valuesOf(undefined), name: ' Guessers ', rules: ['ssh'] }

describe('the form', () => {
  test('begins with one that asks first', () => {
    expect(valuesOf(undefined)).toMatchObject({ kind: 'block', asks: true, isEverywhere: false })
  })
  test('gives back what it was given', () => {
    const p = playbookOf({ ...good, isEverywhere: true, asks: false, most: '5', keep: ' 10.0.0.0/8 ,, 192.0.2.1' }, 7n, true)
    expect(p).toMatchObject({ id: 7n, name: 'Guessers', enabled: true, ruleIds: ['ssh'], kind: ActionKind.BLOCK_ADDRESS, scope: PlaybookScope.EVERY_HOST, minutes: 1440, asks: false, mostPerHour: 5, keep: ['10.0.0.0/8', '192.0.2.1'] })
    expect(playbookOf(valuesOf(p), 7n, true)).toEqual(p)
  })
  test('never cuts every host off', () => {
    expect(playbookOf({ ...good, kind: 'isolate', isEverywhere: true }, 0n, true).scope).toBe(PlaybookScope.HOST)
  })
  test('says what is missing', () => {
    expect(problems(good)).toEqual({})
    expect(Object.keys(problems({ ...good, name: ' ', rules: [], keep: Array(51).fill('a').join(',') }))).toEqual(['name', 'rules', 'keep'])
    expect(problems({ ...good, rules: Array(51).fill('a') }).rules).toBe('At most 50.')
  })
  test.each(['', '0', '201', '1.5', 'many'])('takes %p for no limit', (most) => {
    expect(problems({ ...good, most }).most).toBe('From 1 to 200.')
  })
  test('keeps a length it does not offer', () => {
    expect(lengths('60')).toHaveLength(4)
    expect(lengths('90').at(-1)).toEqual({ value: '90', label: '90 minutes' })
  })
  test('lets go of rules that what is chosen cannot follow', () => {
    expect(followed(['a', 'b'], [{ ruleId: 'b' }, { ruleId: 'c' }])).toEqual(['b'])
  })
})

test('a playbook is worded', () => {
  const p = playbookOf(good, 1n, true)
  expect(does(p)).toBe('Block the address on the host of the alert for 1 day. An administrator has to agree each time.')
  expect(does({ ...p, kind: ActionKind.ISOLATE_HOST, asks: false, minutes: 60 })).toBe('Cut the host off for 1 hour. Nobody is asked.')
  expect(does({ ...p, kind: ActionKind.LOCK_ACCOUNT, scope: PlaybookScope.EVERY_HOST })).toContain('Lock the account on every host')
  expect(rulesOf({ playbook: { ...p, ruleIds: ['ssh', 'old'] }, ruleTitles: ['SSH passwords being guessed', ''] })).toBe('SSH passwords being guessed, old (gone)')
  expect([state(p), state({ enabled: true, asks: false }), state({ enabled: false, asks: false })].map((s) => s.label)).toEqual(['asks first', 'acts alone', 'off'])
})

test('a trial is worded', () => {
  expect(outcome({ alerts: 0, runs: 0, over: 0 }, true)).toBe('These rules raised no alert within the last 7 days.')
  expect(outcome({ alerts: 12, runs: 5, over: 2 }, false)).toBe('These rules raised 12 alerts within the last 7 days. It would have acted at 5 of them. It would have left 2 alone for being over its limit for an hour.')
  expect(outcome({ alerts: 3, runs: 3, over: 0 }, true)).toContain('asked an administrator at each of them.')
  expect(outcome({ alerts: 3, runs: 0, over: 0 }, true)).toContain('It would have done nothing.')
  expect(outcome({ alerts: 1, runs: 1, over: 0 }, false)).toEndWith('7 days. It would have acted.')
  expect(trialOf({ target: '203.0.113.9', host: '' }, 'block')).toBe('Block 203.0.113.9 on every host')
  expect(trialOf({ target: '', host: 'web-01' }, 'lock')).toBe('Lock no account on web-01')
  expect(trialOf({ target: '', host: 'web-01' }, 'isolate')).toBe('Cut web-01 off')
})
