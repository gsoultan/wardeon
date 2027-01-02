// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// What people do about alerts, in words: where one stands, what it turned
// out to be, and what somebody did.

import { Role } from '../gen/wardeon/v1/access_pb'
import { AlertStatus, Verdict, type WorkEntry } from '../gen/wardeon/v1/detection_pb'
import { Severity } from '../gen/wardeon/v1/ingest_pb'

/** The hub's own limits: alerts changed at once, and bytes of a note. */
export const MAX_AT_ONCE = 200
export const MAX_NOTE_BYTES = 4096

// None of the colours of a severity, which stands next to it.
export const STATUS: Record<AlertStatus, { label: string; color: string }> = {
  [AlertStatus.UNSPECIFIED]: { label: 'new', color: 'lime' },
  [AlertStatus.NEW]: { label: 'new', color: 'lime' },
  [AlertStatus.IN_PROGRESS]: { label: 'in progress', color: 'violet' },
  [AlertStatus.CLOSED]: { label: 'closed', color: 'teal' },
}

export const VERDICT: Record<Verdict, string> = {
  [Verdict.UNSPECIFIED]: '',
  [Verdict.HANDLED]: 'handled',
  [Verdict.EXPECTED]: 'expected',
  [Verdict.FALSE_ALARM]: 'false alarm',
}

/** Which alerts or incidents a page shows. */
export type Show = 'todo' | 'mine' | 'closed' | 'all'

/** The lowest severities a list can be cut to. */
export const LEVELS = [
  { value: String(Severity.UNSPECIFIED), label: 'Any severity' },
  { value: String(Severity.MEDIUM), label: 'Medium and up' },
  { value: String(Severity.HIGH), label: 'High and up' },
  { value: String(Severity.CRITICAL), label: 'Critical' },
]

/** The lowest severity that an address asks for, if it is one of those offered. */
export function levelOf(value: unknown): { level?: number } {
  return typeof value === 'number' && LEVELS.some((l) => l.value === String(value)) ? { level: value } : {}
}

/** The views of who may work on alerts, and of everybody. */
export const SHOW: { value: Show; label: string }[] = [
  { value: 'todo', label: 'To do' },
  { value: 'mine', label: 'Mine' },
  { value: 'closed', label: 'Closed' },
  { value: 'all', label: 'All' },
]

/** What the hub is asked for to show those. */
export function shown(show: Show, me: string): { statuses: AlertStatus[]; owner: string } {
  switch (show) {
    case 'todo':
      return { statuses: [AlertStatus.NEW, AlertStatus.IN_PROGRESS], owner: '' }
    case 'mine':
      return { statuses: [AlertStatus.IN_PROGRESS], owner: me }
    case 'closed':
      return { statuses: [AlertStatus.CLOSED], owner: '' }
    case 'all':
      return { statuses: [], owner: '' }
  }
}

/** Whether an account with this role may work on alerts. */
export function mayWork(role: Role | undefined): boolean {
  return role === Role.ANALYST || role === Role.ADMIN
}

/** What is wrong with a note, if anything. */
export function noteProblem(note: string): string | undefined {
  return new TextEncoder().encode(note.trim()).length > MAX_NOTE_BYTES ? 'This is too long for a note. Shorten it.' : undefined
}

/** What somebody did who changed nothing else. */
export const NOTE = 'Wrote a note'

/** What somebody did, seen from how the alert stood before. */
export function deed(before: WorkEntry | undefined, now: WorkEntry): string {
  const was = { status: before?.status ?? AlertStatus.NEW, verdict: before?.verdict ?? Verdict.UNSPECIFIED, owner: before?.owner ?? '' }
  if (now.status === was.status && now.owner === was.owner && now.verdict === was.verdict) return NOTE
  if (now.status === AlertStatus.CLOSED) {
    if (was.status === AlertStatus.CLOSED && now.verdict === was.verdict) return now.owner === '' ? 'Left it to nobody' : `Handed it to ${now.owner}`
    return now.verdict === Verdict.FALSE_ALARM ? 'Closed it as a false alarm' : `Closed it as ${VERDICT[now.verdict]}`
  }
  if (now.status === AlertStatus.NEW) return 'Put it back among the new ones'
  if (now.owner === now.by && now.owner !== '') return was.status === AlertStatus.CLOSED ? 'Took it up again' : 'Took it up'
  if (now.owner !== was.owner) return now.owner === '' ? 'Left it to nobody' : `Handed it to ${now.owner}`
  return 'Opened it again'
}
