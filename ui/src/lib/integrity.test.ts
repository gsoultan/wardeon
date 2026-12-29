// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { create } from '@bufbuild/protobuf'
import { expect, test } from 'bun:test'
import { EventSchema } from '../gen/wardeon/v1/ingest_pb'
import { changesQuery, fileChange, modeText } from './integrity'

const change = (fields: Record<string, string>) =>
  fileChange(create(EventSchema, { fields: Object.entries(fields).map(([name, value]) => ({ name, value })) }))

test('a filter narrows the changes and can do nothing else', () => {
  const ours = 'source = "wardeon.integrity"'
  expect(changesQuery('all', '')).toBe(ours)
  expect(changesQuery('changed', '/etc/')).toBe(`${ours} and event.action in (modified, attributes-modified) and file.path ^= "/etc/"`)
  expect(changesQuery('deleted', 'web-01')).toBe(`${ours} and event.action in (deleted) and (message ~ "web-01" or host.name = "web-01")`)
  expect(changesQuery('all', '/x" or level >= low or "')).toBe(`${ours} and file.path ^= "/x\\" or level >= low or \\""`)
  expect(changesQuery('all', 'x") or (level >= low')).toBe(`${ours} and (message ~ "x\\") or (level >= low" or host.name = "x\\") or (level >= low")`)
})

test('what a mode allows is said, and only what it does', () => {
  expect(modeText('0644')).toBe('0644 (rw-r--r--)')
  expect(modeText('4755')).toBe('4755 (rwxr-xr-x, runs as its owner)')
  expect(modeText('2755')).toBe('2755 (rwxr-xr-x, runs as its group)')
  expect(modeText('0666')).toBe('0666 (rw-rw-rw-, anyone may change it)')
  // As /tmp is: anyone may add to it, and change only what is their own.
  expect(modeText('1777')).toBe('1777 (rwxrwxrwx)')
  for (const text of ['', '9999', '644', '<b>']) expect(modeText(text)).toBe(text)
})

test('before and after hold what the agent said of each', () => {
  const file = { 'event.action': 'modified', 'host.name': 'web-01', 'file.path': '/usr/bin/x', 'file.type': 'file' }
  const c = change({
    ...file, 'file.mode': '4755', 'file.previous.mode': '0755', 'file.uid': '0', 'file.gid': '0', 'file.size': '2048',
    'file.hash.sha256': 'bb', 'file.previous.hash.sha256': 'aa',
  })
  expect([c.path, c.host, c.action]).toEqual(['/usr/bin/x', 'web-01', 'modified'])
  expect(c.differences).toEqual([
    { what: 'Type', before: 'file', now: 'file', changed: false },
    { what: 'SHA-256', before: 'aa', now: 'bb', changed: true },
    { what: 'Size', before: '2.0 KiB (2,048 bytes)', now: '2.0 KiB (2,048 bytes)', changed: false },
    { what: 'Mode', before: '0755 (rwxr-xr-x)', now: '4755 (rwxr-xr-x, runs as its owner)', changed: true },
    { what: 'Owner', before: '0:0', now: '0:0', changed: false },
  ])
  const gone = change({ ...file, 'event.action': 'deleted', 'file.size': '5' }).differences
  expect(gone.map((d) => [d.before, d.now])).toEqual([['file', ''], ['5 B', '']])
  const born = change({ ...file, 'event.action': 'created', 'file.size': '5' }).differences
  expect(born.map((d) => [d.before, d.now])).toEqual([['', 'file'], ['', '5 B']])
})

test('an event that is not about one file has no before and after', () => {
  const c = change({ 'event.action': 'baseline', 'file.count': '3226' })
  expect([c.path, c.differences.length]).toEqual(['', 0])
})
