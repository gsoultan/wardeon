// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { create } from '@bufbuild/protobuf'
import { expect, test } from 'bun:test'
import { CountResponseSchema, Look, Measure, PanelSchema, QuestionSchema, Subject, type Question } from '../gen/wardeon/v1/dashboard_pb'
import { SearchEventsResponseSchema } from '../gen/wardeon/v1/hub_pb'
import { Severity } from '../gen/wardeon/v1/ingest_pb'
import { REST, SERIES } from './charts'
import { addsUp, copyName, csv, figure, fileName, groupName, moved, panelOf, problems, relooked, remarks, rowsOf, series, shortfall, unseen, valuesOf, wayTo, words } from './dashboards'

const ask = (q: Partial<Omit<Question, '$typeName' | '$unknown'>>) => create(QuestionSchema, { subject: Subject.EVENTS, measure: Measure.COUNT, ...q })
const panel = (look: Look, q: Parameters<typeof ask>[0], limit = 0) => create(PanelSchema, { title: 'One', look, limit, question: ask(q) })

test('a panel that is changed to nothing else stays as it is', () => {
  for (const p of [
    panel(Look.TOP, { by: 'source.ip', search: 'a = 1', measure: Measure.SUM, field: 'source.bytes' }, 20),
    panel(Look.TIME, { by: 'level' }, 6),
    panel(Look.EVENTS, { search: 'a = 1' }, 50),
    panel(Look.NUMBER, { subject: Subject.ALERTS, minSeverity: Severity.HIGH }),
  ]) expect(panelOf(valuesOf(p))).toEqual(p)
})

test('what the form does not ask for is not sent', () => {
  const filled = { ...valuesOf(undefined), title: ' T ', by: 'a.b', search: 'x = 1', measure: String(Measure.SUM), field: 'n', minSeverity: String(Severity.HIGH) }
  const alerts = panelOf({ ...filled, look: String(Look.TOP), subject: String(Subject.ALERTS), limit: '7' })
  expect(alerts).toEqual(create(PanelSchema, { title: 'T', look: Look.TOP, limit: 7, question: { subject: Subject.ALERTS, minSeverity: Severity.HIGH, by: 'a.b', measure: Measure.COUNT } }))
  const events = panelOf({ ...filled, look: String(Look.EVENTS), subject: String(Subject.ALERTS) }).question
  expect(events).toEqual(ask({ search: 'x = 1' }))
  expect(panelOf({ ...filled, look: String(Look.NUMBER) }).question?.by).toBe('')
})

test('what is wrong with a panel is said at its field', () => {
  const good = { ...valuesOf(undefined), title: 'T' }
  expect(problems(good)).toEqual({})
  expect(Object.keys(problems({ ...good, title: ' ', look: String(Look.TOP) }))).toEqual(['title', 'by'])
  expect(Object.keys(problems({ ...good, by: 'a b' }))).toEqual(['by'])
  expect(Object.keys(problems({ ...good, measure: String(Measure.SUM) }))).toEqual(['field'])
  expect(Object.keys(problems({ ...good, by: 'a', limit: '7' }))).toEqual(['limit'])
  for (const limit of ['', 'x', '0', '2.5']) expect(Object.keys(problems({ ...good, by: 'a', limit }))).toEqual(['limit'])
  expect(problems({ ...good, by: 'a', limit: '7', look: String(Look.TOP) })).toEqual({})
  // So many lines are no chart.
  expect(relooked({ ...good, look: String(Look.TOP), limit: '40' }, String(Look.TIME)).limit).toBe('5')
  expect(relooked({ ...good, look: String(Look.TOP), limit: '40' }, String(Look.EVENTS)).limit).toBe('40')
})

test('a group leads to its events and to no others', () => {
  const value = { value: 'x" or a = "1' }
  expect(wayTo(ask({ by: 'user.name' }), value)).toEqual({ to: 'search', q: String.raw`user.name = "x\" or a = \"1"` })
  expect(wayTo(ask({ by: 'http.response.status_code', search: 'a = 1 or b = 2' }), { value: '500' })).toEqual({ to: 'search', q: '(a = 1 or b = 2) and http.response.status_code = 500' })
  expect(wayTo(ask({ by: 'level', search: 'a = 1' }), { value: 'high' })).toEqual({ to: 'search', q: 'a = 1 and level = high' })
  expect(wayTo(ask({ by: 'source' }), { value: 'gateon.waf' })).toEqual({ to: 'search', q: 'source = "gateon.waf"' })
  const alerts = (by: string) => ask({ subject: Subject.ALERTS, by })
  expect(wayTo(alerts('rule'), { value: 'r1' })).toEqual({ to: 'rule', id: 'r1' })
  expect(wayTo(alerts('technique'), { value: 'T1110' })).toEqual({ to: 'technique', id: 'T1110' })
  expect(wayTo(alerts('owner'), { value: 'ann' })).toBeUndefined()
  expect(wayTo(alerts('host.name'), { value: 'web-01' })).toEqual({ to: 'search', q: 'host.name = "web-01"' })
})

test('groups are called what people call them', () => {
  expect(groupName(ask({ by: 'source.geo.country_iso_code' }), { value: 'NL', name: '' })).toBe('Netherlands')
  expect(groupName(ask({ by: 'technique' }), { value: 'T1110', name: '' })).toBe('T1110 Brute Force')
  expect(groupName(ask({ by: 'rule' }), { value: 'r1', name: 'A rule' })).toBe('A rule')
  expect(groupName(ask({ by: 'x' }), { value: '', name: '' })).toBe('(empty)')
})

const answer = create(CountResponseSchema, {
  groups: [{ value: 'a', number: 5, count: 5, steps: [2, 3] }, { value: 'b', number: 1, count: 1, steps: [0, 1] }],
  total: { number: 9, count: 9, steps: [3, 6] },
  ungrouped: 1,
  groupCount: 4,
  firstStepUnixNanos: 1_780_000_000_000_000_000n,
  stepNanos: 3_600_000_000_000n,
})

test('the parts of a chart make up the whole', () => {
  const { lines, given } = series(ask({ by: 'x' }), answer, new Map([['b', 3]]))
  expect(lines.map((l) => [l.name, l.color, l.steps])).toEqual([['a', SERIES[0] ?? '', [2, 3]], ['b', SERIES[3] ?? '', [0, 1]], ['All others', REST, [1, 2]]])
  expect(given.get('b')).toBe(3)
  // The rest of an average, or of alerts on several hosts each, says nothing.
  expect(addsUp(ask({ by: 'x', measure: Measure.AVERAGE, field: 'n' }))).toBe(false)
  expect(addsUp(ask({ by: 'host.name', subject: Subject.ALERTS }))).toBe(false)
  expect(series(ask({ by: 'host.name', subject: Subject.ALERTS }), answer, new Map()).lines).toHaveLength(2)
})

test('levels are in their order, each in its own colour', () => {
  const r = create(CountResponseSchema, { groups: [{ value: 'high', steps: [1] }, { value: 'info', steps: [1] }, { value: 'low', steps: [1] }], total: { steps: [3] } })
  const { lines } = series(ask({ by: 'level' }), r, new Map())
  expect(lines.map((l) => l.name)).toEqual(['info', 'low', 'high'])
  expect(lines[2]?.color).toContain('orange')
})

test('a number says what it leaves out', () => {
  const told = (r: typeof answer, by = 'x') => remarks(ask({ by }), r, 100n, () => 'then', String)
  expect(told(answer)).toEqual(['1 of 9 have no x.'])
  expect(told(answer, '')).toEqual([])
  const worst = create(CountResponseSchema, { countedAfterUnixNanos: 100n + 61_000_000_000n, approximate: true, damagedBlocks: 2n })
  expect(told(worst)).toHaveLength(3)
  expect(told(worst)[0]).toContain('since then')
})

test('a file for a spreadsheet has no formulas from an attacker in it', () => {
  expect(csv([['a', 'b'], ['=1+1', 2], ['@x', -3], ['say "hi", you', 0.5]])).toBe('a,b\r\n\'=1+1,2\r\n\'@x,-3\r\n"say ""hi"", you",0.5\r\n')
  expect(csv([['-1\n=2']])).toBe('"\'-1\n=2"\r\n')
  expect(fileName('Failed: sign-ins!')).toBe('failed-sign-ins.csv')
  expect(fileName('…')).toBe('panel.csv')
})

test('each panel has its rows', () => {
  expect(rowsOf(panel(Look.NUMBER, {}), answer)).toEqual([['Events'], [9]])
  expect(rowsOf(panel(Look.TOP, { by: 'x' }), answer)).toEqual([['x', 'Events'], ['a', 5], ['b', 1]])
  expect(rowsOf(panel(Look.TOP, { by: 'source.geo.country_iso_code' }), create(CountResponseSchema, { groups: [{ value: 'NL', number: 2 }] }))).toEqual([['source.geo.country_iso_code', 'name', 'Events'], ['NL', 'Netherlands', 2]])
  const time = rowsOf(panel(Look.TIME, { by: 'x' }), answer)
  expect(time[0]).toEqual(['from', 'a', 'b', 'All others'])
  expect(time[2]).toEqual([new Date(1_780_003_600_000).toISOString(), 3, 1, 2])
})

test('a panel is told in words', () => {
  expect(words(panel(Look.TOP, { by: 'source.ip', search: 'a = 1' }))).toBe('The 10 source.ip with the most: events with a = 1.')
  expect(words(panel(Look.NUMBER, { subject: Subject.ALERTS, minSeverity: Severity.HIGH }))).toBe('One number: alerts, high and up.')
  expect(words(panel(Look.TIME, { by: 'x', measure: Measure.AVERAGE, field: 'n' }))).toBe('Over time: the average of n in all events, for each x.')
})

test('numbers are written as what they are', () => {
  expect(figure(1234.5, ask({}))).toBe((1235).toLocaleString())
  expect(figure(2.345, ask({ measure: Measure.AVERAGE, field: 'n' }))).toBe((2.35).toLocaleString())
  expect(figure(2048, ask({ measure: Measure.SUM, field: 'source.bytes' }))).toBe('2.0 KiB')
  expect(figure(NaN, ask({}))).toBe('—')
  expect(csv([[1, NaN]])).toBe('1,\r\n')
})

test('panels are moved one at a time', () => {
  expect(moved(['a', 'b', 'c'], 0, 1)).toEqual(['b', 'a', 'c'])
  expect(moved(['a', 'b', 'c'], 2, 1)).toEqual(['a', 'c', 'b'])
  expect(copyName('x'.repeat(100))).toHaveLength(100)
})

test('groups that are not drawn are told of', () => {
  const r = (groupCount: number, approximate = false) => create(CountResponseSchema, { groups: [{ value: 'a' }, { value: 'b' }], groupCount, approximate })
  expect(unseen(ask({ by: 'x' }), r(2), String)).toBeUndefined()
  expect(unseen(ask({ by: 'x' }), r(3), String)).toBe('1 more is not shown.')
  expect(unseen(ask({ by: 'x' }), r(9, true), String)).toBe('At least 7 more are not shown.')
  expect(unseen(ask({}), r(9), String)).toBeUndefined()
})

test('events that may not be all there are say so', () => {
  const one = create(SearchEventsResponseSchema, { events: [{}] })
  expect(shortfall(one)).toEqual([])
  expect(shortfall({ ...one, outOfTime: true, damagedBlocks: 2n })).toHaveLength(2)
  // Nothing found has words of its own.
  expect(shortfall({ ...one, events: [], outOfTime: true })).toEqual([])
})
