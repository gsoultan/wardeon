// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { create } from '@bufbuild/protobuf'
import { expect, test } from 'bun:test'
import { DeviceSettingsSchema } from '../gen/wardeon/v1/device_pb'
import { MAX_FROM, MAX_FROM_TEXT, problems, sendTo, settingsOf, silences, valuesOf, type Values } from './devices'

const NEW: Values = { name: 'fw-1', from: '10.0.0.1', silentAfter: '0', relay: false }

test('a form holds a device and gives it back as it was', () => {
  const device = create(DeviceSettingsSchema, { name: 'fw-1', from: ['10.0.0.1', '2001:db8::/64'], silentAfterMinutes: 45, relay: true })
  expect(valuesOf(device)).toEqual({ name: 'fw-1', from: '10.0.0.1, 2001:db8::/64', silentAfter: '45', relay: true })
  expect(settingsOf(valuesOf(device))).toEqual(device)
})

test('a new one begins with the address somebody sent from, and is never missed until somebody says so', () => {
  expect(valuesOf(undefined)).toEqual({ name: '', from: '', silentAfter: '0', relay: false })
  expect(valuesOf(undefined, '192.0.2.7').from).toBe('192.0.2.7')
})

test('spaces and empty parts do not reach the hub', () => {
  const asked = settingsOf({ ...NEW, name: ' fw-1 ', from: ' 10.0.0.1 ,, 10.0.8.0/24; ' })
  expect([asked.name, asked.from]).toEqual(['fw-1', ['10.0.0.1', '10.0.8.0/24']])
})

test('what is missing or cannot be right is said at its field', () => {
  expect(problems(NEW)).toEqual({})
  expect(problems({ ...NEW, name: ' ', from: ' , ' })).toEqual({ name: 'Type a name for it.', from: 'Type the address it sends from.' })
  expect(problems({ ...NEW, name: 'my firewall' }).name).toContain('only')
  for (const from of ['10.0.0.1', '10.0.8.0/24', '2001:db8::1', '2001:DB8::/32', '::1', 'fe80::1, 10.0.0.1']) expect([from, problems({ ...NEW, from })]).toEqual([from, {}])
  for (const odd of ['fw-1.example.com', '10.0.0.1:514', 'face', '10', '10.0.0', '10.0.0.0/', '10.0.0.0/8/8', 'fd00:1']) {
    expect(problems({ ...NEW, from: `10.0.0.1, ${odd}` }).from).toStartWith(`${odd} is no address`)
  }
})

test('as many addresses fit as the hub takes', () => {
  const longest = '2001:0db8:1111:2222:3333:4444:5555:6666/128'
  const all = Array<string>(MAX_FROM).fill(longest).join(', ')
  expect(problems({ ...NEW, from: all })).toEqual({})
  expect(all.length).toBeLessThanOrEqual(MAX_FROM_TEXT)
  expect(problems({ ...NEW, from: `${all}, ::1` }).from).toStartWith('At most 16.')
})

test('the times to choose from hold the one the device has', () => {
  const labels = (its: string) => silences(its).map((s) => s.label)
  expect(labels('0')).toEqual(['Never', 'After 15 minutes', 'After 1 hour', 'After 6 hours', 'After 1 day', 'After 3 days', 'After 7 days'])
  expect(labels('60')).toEqual(labels('0'))
  expect(labels('90').slice(0, 4)).toEqual(['Never', 'After 15 minutes', 'After 1 hour', 'After 90 minutes'])
})

test('where devices send to is said by port', () => {
  expect(sendTo({ listen: '', listenTls: '', listenNetflow: '' })).toBe('')
  expect(sendTo({ listen: '0.0.0.0:514', listenTls: '', listenNetflow: '' })).toBe('syslog to port 514 over UDP or TCP')
  expect(sendTo({ listen: '', listenTls: '[::]:6514', listenNetflow: '' })).toBe('syslog to port 6514 over TLS')
  expect(sendTo({ listen: '[::]:514', listenTls: '0.0.0.0:6514', listenNetflow: '' })).toBe('syslog to port 514 over UDP or TCP or to port 6514 over TLS')
  // Nobody is sent to a port that only the hub's own computer reaches.
  expect(sendTo({ listen: '127.0.0.1:514', listenTls: '10.0.0.9:6514', listenNetflow: '' })).toBe('syslog to port 6514 over TLS')
  expect(sendTo({ listen: '127.0.0.1:514', listenTls: '[::1]:6514', listenNetflow: '' })).toBe('')
  expect(sendTo({ listen: '', listenTls: '', listenNetflow: '0.0.0.0:2055' })).toBe('NetFlow to port 2055')
  expect(sendTo({ listen: '[::]:514', listenTls: '', listenNetflow: '[::]:2055' })).toBe('syslog to port 514 over UDP or TCP, or NetFlow to port 2055')
  expect(sendTo({ listen: '[::]:514', listenTls: '[::]:6514', listenNetflow: '[::]:2055' })).toBe('syslog to port 514 over UDP or TCP or to port 6514 over TLS, or NetFlow to port 2055')
})
