// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { expect, test } from 'bun:test'
import { create } from '@bufbuild/protobuf'
import { ContainerSchema, ContainerState, NetworkInterfaceSchema } from '../gen/wardeon/v1/inventory_pb'
import { changesOn, choice, machine, notable, ofHost, reach, since, size } from './inventory'

test('the address says what is chosen, and anything else in it is left out', () => {
  expect(choice({ show: 'ports', q: 443 })).toEqual({ show: 'ports', q: '443' })
  expect(choice({ show: 'constructor', q: '' })).toEqual({})
  expect(choice({ show: ['ports'], q: { a: 1 } })).toEqual({})
  expect(choice({ q: 'x'.repeat(200) }).q).toHaveLength(128)
})

test('a port only the host itself reaches is told from one that others do', () => {
  for (const a of ['127.0.0.1', '127.0.0.53', '::1']) expect(reach(a)).toBe('from this host only')
  for (const a of ['0.0.0.0', '::']) expect(reach(a)).toBe('on every address')
  for (const a of ['10.0.0.5', 'fe80::1', '::ffff:10.0.0.5']) expect(reach(a)).toBe('on this address only')
})

test('a machine is described by what is known of it', () => {
  expect(size({ cpus: 2, memoryBytes: 2n << 30n })).toBe('2 processors, 2.0 GiB of memory')
  expect(size({ cpus: 1, memoryBytes: 0n })).toBe('1 processor')
  expect(size({ cpus: 0, memoryBytes: 0n })).toBe('')
  expect(machine({ vendor: 'Dell Inc.', model: 'PowerEdge R660' })).toBe('Dell Inc. PowerEdge R660')
  expect(machine({ vendor: 'KVM', model: 'KVM Virtual Machine' })).toBe('KVM Virtual Machine')
  expect(machine({ vendor: '', model: '' })).toBe('')
})

test('a container says since when it runs or how it ended, and nothing if it never ran', () => {
  const at = BigInt(Date.now() - 3 * 3_600_000) * 1_000_000n
  const of = (state: ContainerState) => since(create(ContainerSchema, { state, startedUnixNanos: at - 1n, endedUnixNanos: at, exitCode: 137 }))
  expect(of(ContainerState.RUNNING)).toBe('Started 3 hours ago')
  expect(of(ContainerState.PAUSED)).toBe('Started 3 hours ago')
  expect(of(ContainerState.ENDED)).toBe('Ended 3 hours ago with code 137')
  expect(since(create(ContainerSchema, { state: ContainerState.CREATED }))).toBe('')
})

test('what a container has of its host is a line for each kind there is', () => {
  const c = create(ContainerSchema, { mounts: '/etc:/host:ro', capabilities: 'NET_ADMIN' })
  expect(ofHost(c)).toEqual(['Files: /etc:/host:ro', 'Rights: NET_ADMIN'])
  expect(ofHost(create(ContainerSchema, {}))).toEqual([])
})

test('interfaces without an address are left out, unless they listen in', () => {
  const all = [{ name: 'eth0', addresses: ['10.0.0.5/24'] }, { name: 'veth1' }, { name: 'tap0', promiscuous: true }]
  expect(notable(all.map((i) => create(NetworkInterfaceSchema, i))).map((i) => i.name)).toEqual(['eth0', 'tap0'])
})

test('the changes of a host are searched for by its name, whatever it is', () => {
  expect(changesOn('web-01')).toBe('source = "wardeon.inventory" and host.name = "web-01"')
  expect(changesOn('500')).toBe('source = "wardeon.inventory" and host.name = 500')
})
