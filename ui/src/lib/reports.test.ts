// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { create } from '@bufbuild/protobuf'
import { expect, test } from 'bun:test'
import { Every, ReportStatusSchema } from '../gen/wardeon/v1/report_pb'
import { clock, covers, problems, reportOf, state, valuesOf, when, zoneName, zones, type Values } from './reports'

const form = (v: Partial<Values>): Values => ({ ...valuesOf(undefined, 420), name: 'x', dashboard: 'security', channel: '7', ...v })

test('a new report is sent on Monday morning where whoever adds it is', () => {
  expect(when(reportOf(form({}), undefined))).toBe('every Monday at 08:00 (UTC+7)')
})

test('what the hub stores is the form, and a day only if it has one', () => {
  const r = reportOf(form({ name: ' Mine ', every: String(Every.MONTH), monthday: '28', weekday: '3', at: '23:59', zone: '-210' }), undefined)
  expect(r).toMatchObject({ id: 0n, changedUnixNanos: 0n, enabled: true, name: 'Mine', dashboardId: 'security', channelId: 7n, day: 28, minute: 1439, zoneMinutes: -210 })
  expect(reportOf(form({ every: String(Every.WEEK), monthday: '28', weekday: '3' }), undefined).day).toBe(3)
  expect(reportOf(form({ every: String(Every.DAY), monthday: '28', weekday: '3' }), undefined).day).toBe(0)
})

test('one that is changed stays what it is, and off', () => {
  for (const every of [Every.DAY, Every.WEEK, Every.MONTH]) {
    const before = { ...reportOf(form({ every: String(every), weekday: '5', monthday: '12', at: '06:05', zone: '345' }), undefined), id: 9n, changedUnixNanos: 5n, enabled: false }
    expect(reportOf(valuesOf(before, 0), before)).toEqual(before)
  }
})

const ALL = { dashboards: [{ value: 'security' }], channels: [{ value: '7' }] }

test('what is missing is said at its field', () => {
  expect(problems(form({}), ALL)).toEqual({})
  expect(Object.keys(problems({ ...valuesOf(undefined, 0), at: '' }, ALL))).toEqual(['name', 'dashboard', 'channel', 'at'])
  for (const at of ['24:00', '8:00', '08:60', 'x']) expect(Object.keys(problems(form({ at }), ALL))).toEqual(['at'])
  // Some browsers add the seconds.
  expect(reportOf(form({ at: '08:30:00' }), undefined).minute).toBe(510)
})

test('what was removed since has to be chosen again, and is not missed before the lists are there', () => {
  const v = form({ dashboard: 'old', channel: '8' })
  expect(Object.keys(problems(v, ALL))).toEqual(['dashboard', 'channel'])
  expect(problems(v, { dashboards: undefined, channels: undefined })).toEqual({})
})

test('a time zone is named as people do, and the one there is can be kept', () => {
  expect([0, 420, -210, 345].map(zoneName)).toEqual(['UTC', 'UTC+7', 'UTC-3:30', 'UTC+5:45'])
  const all = zones('15', 420)
  expect(all.find((z) => z.value === '420')?.label).toBe('UTC+7, as here now')
  expect(all.filter((z) => z.value === '15')).toHaveLength(1)
  expect(new Set(all.map((z) => z.value)).size).toBe(all.length)
  expect(all.map((z) => Number(z.value))).toEqual(all.map((z) => Number(z.value)).sort((a, b) => a - b))
})

test('when it is sent and of what it tells is put in words', () => {
  const r = { minute: 65, zoneMinutes: 0 }
  expect(when({ ...r, every: Every.DAY, day: 0 })).toBe('every day at 01:05 (UTC)')
  expect(when({ ...r, every: Every.WEEK, day: 7 })).toBe('every Sunday at 01:05 (UTC)')
  expect(when({ ...r, every: Every.MONTH, day: 1 })).toBe('on day 1 of each month at 01:05 (UTC)')
  expect([Every.DAY, Every.WEEK, Every.MONTH].map((e) => covers(String(e)))).toEqual(['Each is of the day up to then.', 'Each is of the week up to then.', 'Each is of the month up to then.'])
  expect(clock(0)).toBe('00:00')
})

test('one that is off does not fail', () => {
  const s = (enabled: boolean, problem: string, sentUnixNanos = 0n) => state(create(ReportStatusSchema, { report: { enabled }, problem, sentUnixNanos })).label
  expect([s(false, 'its channel is gone'), s(true, 'its channel is gone', 5n), s(true, ''), s(true, '', 5n)]).toEqual(['off', 'failing', 'ready', 'working'])
})
