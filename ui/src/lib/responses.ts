// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// What the hub has hosts do: how the console words it, who may ask for what,
// and what the form that asks for it holds.

import { create } from '@bufbuild/protobuf'
import { queryOptions } from '@tanstack/react-query'
import { Role } from '../gen/wardeon/v1/access_pb'
import type { Alert } from '../gen/wardeon/v1/detection_pb'
import type { Process } from '../gen/wardeon/v1/inventory_pb'
import { ActionKind, ActionState, StartActionRequestSchema, type Action, type Responder, type StartActionRequest } from '../gen/wardeon/v1/response_pb'
import { count } from './format'
import { call, responses } from './hub'

/** What the hub knows of actions is under this key. */
export const RESPONSES = ['responses'] as const

/** The hub's own limits. */
export const MAX_REASON = 300
export const MAX_TARGET = 256
export const MAX_HOSTS = 200

/** The hosts that let the hub act on them. */
export const respondersQuery = queryOptions({
  queryKey: [...RESPONSES, 'hosts'],
  queryFn: ({ signal }) => call(() => responses.listResponders({}, { signal, timeoutMs: 10_000 })),
  refetchInterval: 60_000,
})

/** What somebody chooses among; a process is stopped from where it is listed. */
export type Kind = 'block' | 'lock' | 'isolate'

export const KINDS: Record<Kind, { kind: ActionKind; label: string; description: string }> = {
  block: { kind: ActionKind.BLOCK_ADDRESS, label: 'Block an address', description: 'Nothing comes from it and nothing goes to it.' },
  lock: { kind: ActionKind.LOCK_ACCOUNT, label: 'Lock an account', description: 'Nobody can sign in to it, and who is signed in is put out.' },
  isolate: { kind: ActionKind.ISOLATE_HOST, label: 'Cut a host off', description: 'It reaches the hub and nobody else. What it serves is down.' },
}
export const KIND_NAMES = ['block', 'lock', 'isolate'] as const

/** What a host allows, in words. */
const ALLOWED: Record<ActionKind, string> = {
  [ActionKind.UNSPECIFIED]: '',
  [ActionKind.BLOCK_ADDRESS]: 'blocking',
  [ActionKind.STOP_PROCESS]: 'stopping processes',
  [ActionKind.LOCK_ACCOUNT]: 'locking accounts',
  [ActionKind.ISOLATE_HOST]: 'cutting off',
}

/** A host and what it allows, in a line. */
export function allows(r: Pick<Responder, 'host' | 'able' | 'online'>): string {
  const words = r.able.map((k) => ALLOWED[k]).filter((k) => k !== '')
  const able = words.length === 4 ? 'all' : words.join(', ')
  return `${r.host} (${able}${r.online ? '' : '; its agent is away'})`
}

/** Those of `hosts` whose agent is not there to do it now. */
export function awayOf(hosts: readonly string[], all: readonly Pick<Responder, 'host' | 'online'>[]): string[] {
  return hosts.filter((h) => all.some((r) => r.host === h && !r.online))
}

/** The names of the hosts on which `kind` can be done. */
export function hostsFor(kind: ActionKind, all: readonly Pick<Responder, 'host' | 'able'>[]): string[] {
  return all.filter((r) => r.able.includes(kind)).map((r) => r.host)
}

export const LENGTHS = [
  { value: '60', label: 'An hour' },
  { value: '1440', label: 'A day' },
  { value: '10080', label: '7 days' },
  { value: '43200', label: '30 days' },
]

/** What the form holds. */
export interface Values {
  kind: Kind
  address: string
  account: string
  hosts: string[]
  minutes: string
  reason: string
}

/** The form, filled in with what is known: an address, an account and hosts of an alert, or one host. */
export function valuesOf(known: Partial<Values>): Values {
  return { kind: 'block', address: '', account: '', hosts: [], minutes: '1440', reason: '', ...known }
}

/** Whether there is anything to choose: a process is stopped from where it is listed. */
export function canAsk(all: readonly Pick<Responder, 'able'>[]): boolean {
  return all.some((r) => r.able.some((k) => k !== ActionKind.STOP_PROCESS))
}

/** The first that can be done on one of these hosts. */
export function firstKind(all: readonly Pick<Responder, 'host' | 'able'>[]): Kind {
  return KIND_NAMES.find((k) => hostsFor(KINDS[k].kind, all).length > 0) ?? 'block'
}

/** What of an alert the form begins with: the address and the account it is about, on the hosts that told of it. */
export function knownOf(a: Pick<Alert, 'about' | 'matched' | 'senders' | 'title'>, all: readonly Pick<Responder, 'host' | 'able'>[]): Partial<Values> {
  const fields = [...a.about, ...a.matched.map((m) => ({ name: m.field, value: m.value }))]
  const of = (name: string) => fields.find((f) => f.name === name && f.value !== '')?.value ?? ''
  const [address, account] = [of('source.ip'), of('user.name')]
  const about: Kind[] = [...(address === '' ? [] : ['block' as const]), ...(account === '' ? [] : ['lock' as const])]
  const kind = about.find((k) => hostsFor(KINDS[k].kind, all).length > 0) ?? firstKind(all)
  const able = hostsFor(KINDS[kind].kind, all)
  return { kind, address, account, hosts: a.senders.filter((h) => able.includes(h)), reason: a.title.slice(0, MAX_REASON) }
}

/** What is wrong with the form, by field; the hub says what else is. */
export function problems(v: Values): Record<string, string> {
  const p: Record<string, string> = {}
  if (v.kind === 'block' && !/^(?=.*[.:])[\da-f.:]+$/i.test(v.address.trim())) p.address = 'Type one address, such as 203.0.113.9.'
  if (v.kind === 'lock' && v.account.trim() === '') p.account = 'Type the name of an account.'
  if (v.hosts.length === 0) p.hosts = 'Choose a host.'
  if (v.hosts.length > MAX_HOSTS) p.hosts = `At most ${MAX_HOSTS} at once.`
  if (v.reason.trim() === '') p.reason = 'Write why, for whoever reads it later.'
  return p
}

/** What the hub is asked for. */
export function requestOf(v: Values, alertId: bigint): StartActionRequest {
  const target = { block: v.address.trim(), lock: v.account.trim(), isolate: '' }[v.kind]
  return create(StartActionRequestSchema, { kind: KINDS[v.kind].kind, target, hosts: v.hosts, minutes: Number(v.minutes), reason: v.reason.trim(), alertId })
}

/** What the hub is asked for to stop a process, which its number alone does not name for long. */
export function stopOf(host: string, p: Pick<Process, 'name' | 'pid' | 'startedUnixNanos'>, reason: string): StartActionRequest {
  return create(StartActionRequestSchema, { kind: ActionKind.STOP_PROCESS, target: p.name, pid: p.pid, startedUnixNanos: p.startedUnixNanos, hosts: [host], reason: reason.trim() })
}

/** Whether somebody with this role has it done without asking an administrator. */
export function isAlone(kind: ActionKind, role: Role | undefined): boolean {
  return role === Role.ADMIN || (role === Role.ANALYST && kind === ActionKind.BLOCK_ADDRESS)
}

/** What one does, as an order. */
export function order(a: Pick<Action, 'kind' | 'target' | 'pid' | 'host'>): string {
  switch (a.kind) {
    case ActionKind.BLOCK_ADDRESS:
      return `Block ${a.target}`
    case ActionKind.STOP_PROCESS:
      return `Stop ${a.target} (${a.pid})`
    case ActionKind.LOCK_ACCOUNT:
      return `Lock the account ${a.target}`
    case ActionKind.ISOLATE_HOST:
      return `Cut ${a.host} off`
    case ActionKind.UNSPECIFIED:
      return 'Something this console does not know'
  }
}

/** Who asked for it: a person, or a playbook by the name it had then. */
export function asker(a: Pick<Action, 'askedBy' | 'playbook'>): string {
  return a.playbook === '' ? a.askedBy : `the playbook ${a.playbook}`
}

export const STATE: Record<ActionState, { label: string; color: string }> = {
  [ActionState.UNSPECIFIED]: { label: 'unknown', color: 'gray' },
  [ActionState.WAITING]: { label: 'to be decided', color: 'orange' },
  [ActionState.ASKED]: { label: 'on its way', color: 'blue' },
  [ActionState.IN_FORCE]: { label: 'in force', color: 'teal' },
  [ActionState.DONE]: { label: 'done', color: 'teal' },
  [ActionState.ENDING]: { label: 'being undone', color: 'blue' },
  [ActionState.ENDED]: { label: 'ended', color: 'gray' },
  [ActionState.FAILED]: { label: 'failed', color: 'red' },
  [ActionState.DECLINED]: { label: 'not agreed', color: 'gray' },
  [ActionState.DROPPED]: { label: 'not done', color: 'yellow' },
}

/** How long it is for. Empty for what has no end. */
export function length(minutes: number): string {
  if (minutes === 0) return ''
  if (minutes % 1440 === 0) return count(minutes / 1440, 'day')
  return minutes % 60 === 0 ? count(minutes / 60, 'hour') : count(minutes, 'minute')
}

/** Whether something is about to change by itself, so that it is asked for more often. */
export function isMoving(a: Pick<Action, 'state'>): boolean {
  return a.state === ActionState.ASKED || a.state === ActionState.ENDING
}

/** What somebody with this role can do about one: decide, undo it, or take it back before it is done. */
export function choices(a: Pick<Action, 'kind' | 'state'>, role: Role | undefined): ('decide' | 'undo' | 'take back')[] {
  if (role !== Role.ADMIN && role !== Role.ANALYST) return []
  switch (a.state) {
    case ActionState.WAITING:
      return role === Role.ADMIN ? ['decide'] : ['take back']
    case ActionState.ASKED:
      return isAlone(a.kind, role) ? ['take back'] : []
    case ActionState.IN_FORCE:
      return isAlone(a.kind, role) ? ['undo'] : []
    default:
      return []
  }
}
