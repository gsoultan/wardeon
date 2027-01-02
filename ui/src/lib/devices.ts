// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// What sends its log as syslog, or NetFlow: what the form of a device holds, what the hub
// is asked for, and how the console words where devices send to.

import { create } from '@bufbuild/protobuf'
import { DeviceSettingsSchema, SyslogTransport, type DeviceSettings, type ListDevicesResponse } from '../gen/wardeon/v1/device_pb'
import { isLoopback, nameProblem } from './agents'
import { addresses } from './channels'
import { count } from './format'

/** The hub's own limit. */
export const MAX_FROM = 16
/** The hub names at most this many of those it does not know. */
export const MAX_UNKNOWN = 32
/** Room for that many networks of IPv6, each with a comma. */
export const MAX_FROM_TEXT = MAX_FROM * 46

export const TRANSPORT: Record<SyslogTransport, string> = {
  [SyslogTransport.UNSPECIFIED]: 'unknown',
  [SyslogTransport.UDP]: 'UDP',
  [SyslogTransport.TCP]: 'TCP',
  [SyslogTransport.TLS]: 'TLS',
  [SyslogTransport.NETFLOW]: 'NetFlow',
}

/** What the form holds. */
export interface Values {
  name: string
  /** The addresses and networks, with a comma between them. */
  from: string
  /** Minutes without a line after which it is missed; 0 for never. */
  silentAfter: string
  relay: boolean
}

/** The form for the device there is, or for a new one that sends from `address`. */
export function valuesOf(before: DeviceSettings | undefined, address = ''): Values {
  if (before === undefined) return { name: '', from: address, silentAfter: '0', relay: false }
  return { name: before.name, from: before.from.join(', '), silentAfter: String(before.silentAfterMinutes), relay: before.relay }
}

/** Minutes in the largest unit that leaves a whole number. */
export function long(minutes: number): string {
  if (minutes % 1440 === 0) return count(minutes / 1440, 'day')
  return minutes % 60 === 0 ? count(minutes / 60, 'hour') : count(minutes, 'minute')
}

const MINUTES = [0, 15, 60, 360, 1440, 4320, 10_080]

/** The times to choose from, with that of the device among them whatever it is. */
export function silences(its: string): { value: string; label: string }[] {
  const all = [...new Set([...MINUTES, Number(its)])].sort((a, b) => a - b)
  return all.map((m) => ({ value: String(m), label: m === 0 ? 'Never' : `After ${long(m)}` }))
}

/** Whether this could be an address or a network, of IPv4 or of IPv6. */
const WHENCE = /^(\d{1,3}(\.\d{1,3}){3}|(?=.*:.*:)[\da-f:.]+)(\/\d{1,3})?$/i

/** What is wrong with the form, by field; the hub says what else is. */
export function problems(v: Values): Partial<Record<keyof Values, string>> {
  const p: Partial<Record<keyof Values, string>> = {}
  const name = v.name.trim()
  const wrong = name === '' ? 'Type a name for it.' : nameProblem(name)
  if (wrong !== undefined) p.name = wrong
  const from = addresses(v.from)
  const odd = from.find((a) => !WHENCE.test(a))
  if (from.length === 0) p.from = 'Type the address it sends from.'
  else if (odd !== undefined) p.from = `${odd} is no address such as 10.0.0.1, and no network such as 10.0.8.0/24.`
  else if (from.length > MAX_FROM) p.from = `At most ${MAX_FROM}. A network takes the place of all addresses in it.`
  return p
}

/** What the hub is asked to store. */
export function settingsOf(v: Values): DeviceSettings {
  return create(DeviceSettingsSchema, { name: v.name.trim(), from: addresses(v.from), silentAfterMinutes: Number(v.silentAfter), relay: v.relay })
}

/** The port in an address such as 0.0.0.0:514 or [::]:514. */
function port(at: string): string {
  return at.slice(at.lastIndexOf(':') + 1)
}

/** Whether another computer than its own reaches the hub there. */
function reached(at: string): boolean {
  return at !== '' && !isLoopback(`http://${at}`)
}

/** What devices send and where to, or nothing if no other computer reaches the hub for that. */
export function sendTo(r: Pick<ListDevicesResponse, 'listen' | 'listenTls' | 'listenNetflow'>): string {
  const ways = [reached(r.listen) && `to port ${port(r.listen)} over UDP or TCP`, reached(r.listenTls) && `to port ${port(r.listenTls)} over TLS`]
  const syslog = ways.filter((w) => w !== false).join(' or ')
  const all = [syslog !== '' && `syslog ${syslog}`, reached(r.listenNetflow) && `NetFlow to port ${port(r.listenNetflow)}`]
  return all.filter((t) => t !== false).join(', or ')
}
