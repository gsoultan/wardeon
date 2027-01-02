// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// What is on the hosts, in words: what the console lists, what of it stands in
// the address, and how it writes what agents tell. Names and commands are text
// from a host an attacker may control.

import { ContainerState, InventoryPart, PasswordState, type Container, type NetworkInterface, type System } from '../gen/wardeon/v1/inventory_pb'
import { isLoopback } from './agents'
import { ago, bytes, count, searchFor } from './format'

/** The hub's own limit. */
export const MAX_FILTER = 128

export type List = 'packages' | 'ports' | 'processes' | 'accounts' | 'containers'
export type Show = 'hosts' | List

interface Words {
  part: InventoryPart
  label: string
  one: string
  many: string
  /** How often an agent looks at them. */
  every: 'minute' | 'hour'
  placeholder: string
}

export const LISTS: Record<List, Words> = {
  packages: { part: InventoryPart.PACKAGES, label: 'Packages', one: 'package', many: 'packages', every: 'minute', placeholder: 'Part of a name, a version or a vendor, or an account' },
  ports: { part: InventoryPart.PORTS, label: 'Open ports', one: 'open port', many: 'open ports', every: 'minute', placeholder: 'A port, an account or a program' },
  processes: { part: InventoryPart.PROCESSES, label: 'Processes', one: 'process', many: 'processes', every: 'hour', placeholder: 'Part of a name or a command, or an account' },
  accounts: { part: InventoryPart.ACCOUNTS, label: 'Accounts', one: 'account', many: 'accounts', every: 'minute', placeholder: 'Part of a name, a group or a shell' },
  containers: { part: InventoryPart.CONTAINERS, label: 'Containers', one: 'container', many: 'containers', every: 'minute', placeholder: 'Part of a name, an image or a path, or running' },
}

export const LIST_NAMES = ['packages', 'ports', 'processes', 'accounts', 'containers'] as const satisfies readonly List[]

function isList(v: unknown): v is List {
  return LIST_NAMES.includes(v as List)
}

/** What is chosen and looked for, as it stands in the address. */
export interface Choice {
  show?: List
  q?: string
}

/** Text from any address. The router reads ?q=500 as a number; a filter is text whatever it says. */
export function textOf(v: unknown): string {
  return v === undefined || typeof v === 'object' ? '' : String(v).slice(0, MAX_FILTER)
}

/** The same from any address. */
export function choice(s: Record<string, unknown>): Choice {
  const q = textOf(s.q)
  return { ...(isList(s.show) && { show: s.show }), ...(q !== '' && { q }) }
}

/** From where a port can be reached, by the address somebody listens on. */
export function reach(address: string): string {
  if (address === '0.0.0.0' || address === '::') return 'on every address'
  const at = address.includes(':') ? `[${address}]` : address
  return isLoopback(`http://${at}`) ? 'from this host only' : 'on this address only'
}

/** How large the machine is, as far as it is known. */
export function size(s: Pick<System, 'cpus' | 'memoryBytes'>): string {
  const cpus = s.cpus > 0 && count(s.cpus, 'processor')
  const memory = s.memoryBytes > 0n && `${bytes(s.memoryBytes)} of memory`
  return [cpus, memory].filter((t) => t !== false).join(', ')
}

/** Who made the machine and what they call it, each once. */
export function machine(s: Pick<System, 'vendor' | 'model'>): string {
  return s.model.startsWith(s.vendor) ? s.model : `${s.vendor} ${s.model}`.trim()
}

export const PASSWORD: Record<PasswordState, string> = {
  [PasswordState.UNSPECIFIED]: '—',
  [PasswordState.NONE]: 'none',
  [PasswordState.LOCKED]: 'locked',
  [PasswordState.SET]: 'set',
}

export const DOES: Record<ContainerState, { label: string; color: string }> = {
  [ContainerState.UNSPECIFIED]: { label: 'unknown', color: 'gray' },
  [ContainerState.CREATED]: { label: 'created', color: 'gray' },
  [ContainerState.RUNNING]: { label: 'running', color: 'teal' },
  [ContainerState.PAUSED]: { label: 'paused', color: 'yellow' },
  [ContainerState.RESTARTING]: { label: 'restarting', color: 'red' },
  [ContainerState.ENDED]: { label: 'ended', color: 'gray' },
  [ContainerState.DEAD]: { label: 'dead', color: 'red' },
}

/** Since when a container does what it does, and how it ended. Nothing if it never ran. */
export function since(c: Pick<Container, 'state' | 'startedUnixNanos' | 'endedUnixNanos' | 'exitCode'>): string {
  const runs = c.state === ContainerState.RUNNING || c.state === ContainerState.PAUSED
  const at = runs ? c.startedUnixNanos : c.endedUnixNanos
  if (at === 0n) return ''
  return runs ? `Started ${ago(at)}` : `Ended ${ago(at)} with code ${c.exitCode}`
}

/** What a container has of its host beside what all have, in lines. */
export function ofHost(c: Pick<Container, 'mounts' | 'shares' | 'capabilities' | 'devices' | 'security'>): string[] {
  const all: [string, string][] = [['Files', c.mounts], ['Shares', c.shares], ['Rights', c.capabilities], ['Devices', c.devices], ['Options', c.security]]
  return all.filter(([, what]) => what !== '').map(([name, what]) => `${name}: ${what}`)
}

/**
 * The interfaces there is something to say of. A host with many containers has
 * one more for each, without an address.
 */
export function notable(all: readonly NetworkInterface[]): NetworkInterface[] {
  return all.filter((i) => i.addresses.length > 0 || i.promiscuous)
}

/** The search for what changed on a host. */
export function changesOn(host: string): string {
  return `source = "wardeon.inventory" and ${searchFor('host.name', host)}`
}
