// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { create } from '@bufbuild/protobuf'
import { expect, test } from 'bun:test'
import { AgentsUpdateSchema, GetUpdatesResponseSchema, LastUpdateSchema, UpdateOutcome, UpdateStage } from '../gen/wardeon/v1/update_pb'
import { doing, ended, isMoving } from './updates'

test('the hub is watched closely only while something happens', () => {
  const at = (stage: UpdateStage, agents = {}) => create(GetUpdatesResponseSchema, { stage, agents: create(AgentsUpdateSchema, agents) })
  expect(isMoving(undefined)).toBe(false)
  expect(isMoving(at(UpdateStage.IDLE))).toBe(false)
  // One that is switched off may not come back for a week.
  expect(isMoving(at(UpdateStage.IDLE, { going: true, older: 1 }))).toBe(false)
  expect(isMoving(at(UpdateStage.IDLE, { underWay: 1 }))).toBe(true)
  for (const stage of [UpdateStage.CHECKING, UpdateStage.FETCHING, UpdateStage.INSTALLING]) {
    expect(isMoving(at(stage))).toBe(true)
    expect(doing(stage)).toBeString()
  }
})

test('how an update ended says what runs now and why', () => {
  const say = (outcome: UpdateOutcome, why = '') => ended(create(LastUpdateSchema, { outcome, from: '0.1.0', to: '0.2.0', why }))
  expect(say(UpdateOutcome.DONE).text).toBe('From 0.1.0 to 0.2.0.')
  expect(say(UpdateOutcome.UNDONE, 'it did not stay up').text).toBe('0.2.0 was put back to 0.1.0: it did not stay up.')
  expect(say(UpdateOutcome.REFUSED, 'it is not signed').text).toBe('Nothing was changed: it is not signed.')
  expect(say(UpdateOutcome.BROKEN, 'no').text).toContain('by hand')
  expect(ended(create(LastUpdateSchema, { outcome: UpdateOutcome.DONE, to: '0.2.0' })).text).toBe('From another version to 0.2.0.')
})
