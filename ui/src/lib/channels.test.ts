// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { create } from '@bufbuild/protobuf'
import { expect, test } from 'bun:test'
import { Severity } from '../gen/wardeon/v1/ingest_pb'
import { ChannelStatusSchema, MailSecurity, type Channel } from '../gen/wardeon/v1/notify_pb'
import { channelOf, leadsElsewhere, nextTry, portFor, problems, state, valuesOf, whereTo, type Values } from './channels'

const ORIGIN = 'https://wardeon.example.com'
const form = (v: Partial<Values>): Values => ({ ...valuesOf(undefined, ORIGIN), name: 'x', ...v })
const MAIL = form({ kind: 'email', host: 'smtp.example.com', user: 'me', password: 'secret', from: 'w@example.com', to: ' a@example.com;b@example.com, ' })

/** What the hub lists of what it was given: no secret. */
function listed(v: Values): Channel {
  const c = channelOf(v, 7n, true)
  if (c.to.case === 'telegram') c.to.value.token = ''
  if (c.to.case === 'email') c.to.value.password = ''
  if (c.to.case === 'webhook') Object.assign(c.to.value, { url: '', origin: new URL(v.url).origin })
  return c
}

test('a new channel tells of what is bad, with links to this console', () => {
  const v = valuesOf(undefined, ORIGIN)
  expect([v.kind, v.minSeverity, v.consoleUrl]).toEqual(['telegram', Severity.HIGH, ORIGIN])
})

test('what the hub stores is the form, without spaces around it and without what belongs to another kind', () => {
  const c = channelOf(form({ name: ' Phone ', token: ' 1:a ', chatId: ' -5 ', url: 'https://left.over', password: 'left over' }), 0n, true)
  expect([c.id, c.enabled, c.name, c.consoleUrl]).toEqual([0n, true, 'Phone', ORIGIN])
  expect(c.to).toMatchObject({ case: 'telegram', value: { token: '1:a', chatId: '-5' } })
  expect(channelOf(MAIL, 7n, false)).toMatchObject({ id: 7n, enabled: false, to: { case: 'email', value: { port: 587, security: MailSecurity.STARTTLS, password: 'secret', to: ['a@example.com', 'b@example.com'] } } })
})

test('a channel can be for reports alone, and its choice of alerts is kept for later', () => {
  const c = channelOf(form({ token: '1:a', chatId: '-5', minSeverity: Severity.CRITICAL, onlyReports: true }), 7n, true)
  expect([c.onlyReports, c.minSeverity]).toEqual([true, Severity.CRITICAL])
  expect(valuesOf(c, ORIGIN)).toMatchObject({ onlyReports: true, minSeverity: Severity.CRITICAL })
  expect(valuesOf(undefined, ORIGIN).onlyReports).toBe(false)
})

test('a password that was typed is not sent once there is no TLS', () => {
  const c = channelOf({ ...MAIL, security: MailSecurity.NONE }, 0n, true)
  expect(c.to).toMatchObject({ case: 'email', value: { user: '', password: '' } })
})

test('what is missing is said at its field', () => {
  expect(Object.keys(problems(form({ name: ' ' }), undefined))).toEqual(['name', 'token', 'chatId'])
  expect(Object.keys(problems(form({ kind: 'webhook' }), undefined))).toEqual(['url'])
  expect(Object.keys(problems(form({ kind: 'email' }), undefined))).toEqual(['host', 'from', 'to'])
  expect(problems(MAIL, undefined)).toEqual({})
  expect(Object.keys(problems({ ...MAIL, to: ' , ' }, undefined))).toEqual(['to'])
  expect(Object.keys(problems({ ...MAIL, user: '' }, undefined))).toEqual(['user'])
  for (const port of ['', '0', '70000', '5 87', 'abc']) expect(Object.keys(problems({ ...MAIL, port }, undefined))).toEqual(['port'])
})

test('a secret the hub has may be left out, but a password only for the same name on the same server', () => {
  const hook = form({ kind: 'webhook', url: 'https://example.com/hooks/1' })
  const bot = form({ token: '1:a', chatId: '-5' })
  for (const v of [MAIL, hook, bot]) {
    const before = listed(v)
    const again = valuesOf(before, 'http://elsewhere')
    expect([again.token, again.password, again.url]).toEqual(['', '', ''])
    expect(again.consoleUrl).toBe(ORIGIN)
    expect(problems(again, before)).toEqual({})
    expect(leadsElsewhere(again, before)).toBe(false)
  }
  const before = listed(MAIL)
  const again = valuesOf(before, ORIGIN)
  for (const other of [{ host: 'smtp.example.net' }, { port: '2525' }, { security: MailSecurity.TLS }, { user: 'you' }]) {
    expect(problems({ ...again, ...other }, before).password).toContain('again')
    expect(leadsElsewhere({ ...again, ...other }, before)).toBe(true)
  }
  expect(problems({ ...again, user: '' }, before)).toEqual({})
})

test('only what changes where alerts end up is tested by itself', () => {
  const before = listed(form({ token: '1:a', chatId: '-5' }))
  const again = valuesOf(before, ORIGIN)
  expect(leadsElsewhere({ ...again, name: 'y', minSeverity: Severity.LOW, consoleUrl: '' }, before)).toBe(false)
  expect(leadsElsewhere({ ...again, chatId: '-6' }, before)).toBe(true)
  expect(leadsElsewhere({ ...again, token: '1:b' }, before)).toBe(true)
  const mail = listed(MAIL)
  expect(leadsElsewhere({ ...valuesOf(mail, ORIGIN), to: 'a@example.com' }, mail)).toBe(true)
  expect(leadsElsewhere({ ...valuesOf(mail, ORIGIN), from: 'x@example.com' }, mail)).toBe(true)
})

test('a port that was typed is not replaced, a usual one is', () => {
  expect(portFor(MailSecurity.TLS, '587')).toBe('465')
  expect(portFor(MailSecurity.NONE, '465')).toBe('25')
  expect(portFor(MailSecurity.TLS, '')).toBe('465')
  expect(portFor(MailSecurity.TLS, '2525')).toBe('2525')
})

test('a channel is said to lead where it does', () => {
  expect(whereTo(listed(MAIL))).toBe('Email to a@example.com and 1 more')
  expect(whereTo(listed({ ...MAIL, to: 'a@example.com' }))).toBe('Email to a@example.com')
  expect(whereTo(listed(form({ kind: 'webhook', url: 'https://example.com/hooks/1' })))).toBe('Webhook at https://example.com')
  expect(whereTo(listed(form({ token: '1:a', chatId: '-5' })))).toBe('Telegram, chat -5')
})

test('a channel that is off is not said to fail', () => {
  const at = (enabled: boolean, problem: string, sentUnixNanos: bigint) => state(create(ChannelStatusSchema, { channel: { enabled }, problem, sentUnixNanos })).label
  expect(at(true, '', 0n)).toBe('ready')
  expect(at(true, '', 1n)).toBe('working')
  expect(at(true, 'no', 1n)).toBe('failing')
  expect(at(false, 'no', 1n)).toBe('off')
  expect(state(create(ChannelStatusSchema, {})).label).toBe('off')
})

test('when it is tried again is said in minutes', () => {
  const now = 1_798_552_989_000
  const at = (s: number) => nextTry(BigInt(now + s * 1000) * 1_000_000n, now)
  expect(nextTry(0n, now)).toBeUndefined()
  expect(at(-5)).toContain('within a minute')
  expect(at(59)).toContain('within a minute')
  expect(at(61)).toContain('in 2 minutes')
  expect(at(900)).toContain('in 15 minutes')
})
