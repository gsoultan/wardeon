// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { create } from '@bufbuild/protobuf'
import { expect, test } from 'bun:test'
import { AlertSchema, AlertStatus, IncidentEntrySchema, IncidentSchema } from '../gen/wardeon/v1/detection_pb'
import { course, grouped, involved, isStill, techniques } from './incidents'

const alert = (id: bigint, title: string, firstUnixNanos: bigint) => create(AlertSchema, { id, title, firstUnixNanos })
const entry = (timeUnixNanos: bigint, by: string, status: AlertStatus, owner: string, alerts: bigint[], note = '') =>
  create(IncidentEntrySchema, { entry: { timeUnixNanos, by, status, owner, note }, alerts })

test('the course is in order of time, with what was done seen from how each alert stood', () => {
  const { IN_PROGRESS } = AlertStatus
  const steps = course(
    [alert(1n, 'Guessing', 10n), alert(2n, 'Login', 30n)],
    [
      entry(20n, 'ann', IN_PROGRESS, 'ann', [1n]),
      entry(40n, 'ann', IN_PROGRESS, 'ann', [2n]),
      entry(50n, 'ann', IN_PROGRESS, 'bob', [1n, 2n], 'yours'),
      entry(60n, 'bob', IN_PROGRESS, 'bob', [3n]),
      entry(65n, 'ann', IN_PROGRESS, 'ann', [2n]),
      entry(66n, 'bob', IN_PROGRESS, 'bob', [3n, 2n], 'mine again'),
      entry(70n, 'bob', IN_PROGRESS, 'bob', [2n], 'called'),
    ],
  )
  expect(steps.map((s) => ('alert' in s ? s.alert.title : `${s.by}: ${s.did}, ${s.about}`))).toEqual([
    'Guessing',
    'ann: Took it up, Guessing',
    'Login',
    'ann: Took it up, Login',
    'ann: Handed it to bob, 2 alerts',
    'bob: Took it up, 1 alert',
    'ann: Took it up, Login',
    'bob: Took it up, 2 alerts',
    'bob: Wrote a note, Login',
  ])
})

test('an entry about nothing is left out', () => {
  expect(course([], [create(IncidentEntrySchema, { alerts: [1n] }), entry(1n, 'ann', AlertStatus.NEW, '', [])])).toEqual([])
})

test('what an incident is about has each name once', () => {
  const involves = [
    { name: 'host.name', value: 'web-01' },
    { name: 'source.ip', value: '203.0.113.7' },
    { name: 'host.name', value: 'db-01' },
  ]
  const i = create(IncidentSchema, { involves })
  expect(grouped(i.involves)).toEqual([['host.name', ['web-01', 'db-01']], ['source.ip', ['203.0.113.7']]])
  expect(involved(i)).toBe('host.name = web-01, db-01; source.ip = 203.0.113.7')
})

test('only techniques are told as such', () => {
  expect(techniques(['attack.t1110.001', 'attack.credential-access', 'attack.t1078', 'cve.2026.1'])).toEqual(['T1110.001', 'T1078'])
})

test('alerts of one rule are no incident, unless somebody said so', () => {
  const [a, b, c] = [alert(1n, 'Guessing', 1n), alert(2n, 'Guessing', 2n), alert(3n, 'Login', 3n)]
  const [found, made] = [create(IncidentSchema), create(IncidentSchema, { byHand: true })]
  expect([isStill(found, [a, b]), isStill(found, [a, c]), isStill(found, [])]).toEqual([false, true, false])
  expect([isStill(made, [a]), isStill(made, [])]).toEqual([true, false])
})
