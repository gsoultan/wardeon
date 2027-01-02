// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { create } from '@bufbuild/protobuf'
import { expect, test } from 'bun:test'
import { Role } from '../gen/wardeon/v1/access_pb'
import { AlertStatus, Verdict, WorkEntrySchema, type WorkEntry } from '../gen/wardeon/v1/detection_pb'
import { deed, levelOf, mayWork, MAX_NOTE_BYTES, noteProblem, shown } from './work'

const { NEW, IN_PROGRESS, CLOSED } = AlertStatus

const entry = (by: string, status: AlertStatus, owner = '', verdict = Verdict.UNSPECIFIED): WorkEntry =>
  create(WorkEntrySchema, { by, status, owner, verdict })

test('each view asks the hub for its alerts and no others', () => {
  expect(shown('todo', 'ann')).toEqual({ statuses: [NEW, IN_PROGRESS], owner: '' })
  expect(shown('mine', 'ann')).toEqual({ statuses: [IN_PROGRESS], owner: 'ann' })
  expect(shown('closed', 'ann')).toEqual({ statuses: [CLOSED], owner: '' })
  expect(shown('all', 'ann')).toEqual({ statuses: [], owner: '' })
})

test('a viewer does not work on alerts, and neither does a role of a later version', () => {
  expect([Role.ADMIN, Role.ANALYST].every(mayWork)).toBe(true)
  for (const role of [undefined, Role.UNSPECIFIED, Role.VIEWER, 9 as Role]) expect(mayWork(role)).toBe(false)
})

test('what somebody did is said from how the alert stood before', () => {
  const taken = entry('ann', IN_PROGRESS, 'ann')
  const closed = entry('ann', CLOSED, 'ann', Verdict.HANDLED)
  const told: [WorkEntry | undefined, WorkEntry, string][] = [
    [undefined, taken, 'Took it up'],
    [undefined, entry('ann', NEW), 'Wrote a note'],
    [undefined, entry('ann', IN_PROGRESS, 'bob'), 'Handed it to bob'],
    [undefined, entry('ann', CLOSED, '', Verdict.FALSE_ALARM), 'Closed it as a false alarm'],
    [taken, taken, 'Wrote a note'],
    [taken, entry('bob', IN_PROGRESS, 'bob'), 'Took it up'],
    [taken, entry('ann', IN_PROGRESS, 'bob'), 'Handed it to bob'],
    [taken, entry('ann', IN_PROGRESS), 'Left it to nobody'],
    [taken, entry('ann', NEW), 'Put it back among the new ones'],
    [taken, closed, 'Closed it as handled'],
    [closed, closed, 'Wrote a note'],
    [closed, entry('bob', CLOSED, 'ann', Verdict.EXPECTED), 'Closed it as expected'],
    [closed, entry('ann', CLOSED, 'bob', Verdict.HANDLED), 'Handed it to bob'],
    [closed, taken, 'Took it up again'],
    [closed, entry('ann', IN_PROGRESS, 'bob'), 'Handed it to bob'],
  ]
  for (const [before, now, says] of told) expect(deed(before, now)).toBe(says)
})

test('a note is measured as the hub does', () => {
  expect(noteProblem('')).toBeUndefined()
  expect(noteProblem(` ${'x'.repeat(MAX_NOTE_BYTES)} `)).toBeUndefined()
  expect(noteProblem('x'.repeat(MAX_NOTE_BYTES + 1))).toBeDefined()
  expect(noteProblem('é'.repeat(MAX_NOTE_BYTES / 2 + 1))).toBeDefined()
})

test('an address opens the alerts at a severity that can be chosen', () => {
  for (const level of [0, 4, 5]) expect(levelOf(level)).toEqual({ level })
  for (const odd of [9, 4.5, '4', undefined, {}]) expect(levelOf(odd)).toEqual({})
})
