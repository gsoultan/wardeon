// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// Alerts as rows, each leading to why it was raised. Their values come from
// events, so they are rendered as text only.

import { Checkbox, Table, Text } from '@mantine/core'
import type { Alert } from '../gen/wardeon/v1/detection_pb'
import { time } from '../lib/format'
import { Severity } from './Severity'
import { Standing } from './Standing'
import { TextLink } from './TextLink'

/** What an alert is about, in one line. */
export function about(a: Alert): string {
  if (a.many) return 'Too many at once to list apart'
  const known = a.about.filter((f) => f.value !== '')
  return known.map((f) => `${f.name} = ${f.value}`).join(', ')
}

/** Picking alerts to do something about them. */
export interface Picking {
  picked: ReadonlySet<bigint>
  /** The most that can be. */
  most: number
  set: (ids: ReadonlySet<bigint>) => void
}

export function AlertTable({ alerts, pick }: { alerts: readonly Alert[]; pick?: Picking | undefined }) {
  const n = pick?.picked.size ?? 0
  const can = Math.min(alerts.length, pick?.most ?? 0)
  const turn = (id: bigint, on: boolean) => {
    const next = new Set(pick?.picked)
    if (on) next.add(id)
    else next.delete(id)
    pick?.set(next)
  }

  return (
    <Table.ScrollContainer minWidth={860}>
      <Table highlightOnHover>
        <Table.Thead>
          <Table.Tr>
            {pick && (
              <Table.Th w={40}>
                <Checkbox
                  size="xs"
                  aria-label="Select all alerts"
                  checked={n > 0 && n === can}
                  indeterminate={n > 0 && n < can}
                  onChange={() => pick.set(new Set(n === can ? [] : alerts.slice(0, pick.most).map((a) => a.id)))}
                />
              </Table.Th>
            )}
            <Table.Th>Severity</Table.Th>
            <Table.Th w="45%">Alert</Table.Th>
            <Table.Th>Status</Table.Th>
            <Table.Th>Events</Table.Th>
            <Table.Th w="12%">From</Table.Th>
            <Table.Th>Last event</Table.Th>
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {alerts.map((a) => (
            <Table.Tr key={String(a.id)}>
              {pick && (
                <Table.Td>
                  <Checkbox
                    size="xs"
                    aria-label={`Select ${a.title}`}
                    checked={pick.picked.has(a.id)}
                    disabled={n >= pick.most && !pick.picked.has(a.id)}
                    onChange={(e) => turn(a.id, e.currentTarget.checked)}
                  />
                </Table.Td>
              )}
              <Table.Td><Severity level={a.severity} /></Table.Td>
              <Table.Td>
                <TextLink to="/alerts/$id" params={{ id: String(a.id) }} fw={500}>{a.title}</TextLink>
                <Text size="sm" c="dimmed" ff="monospace" style={{ wordBreak: 'break-all' }}>{about(a)}</Text>
              </Table.Td>
              <Table.Td><Standing work={a.work} /></Table.Td>
              <Table.Td><Text size="sm">{a.count.toLocaleString()}</Text></Table.Td>
              <Table.Td><Text size="sm">{a.senders.join(', ')}</Text></Table.Td>
              <Table.Td><Text size="sm" ff="monospace" style={{ whiteSpace: 'nowrap' }}>{time(a.lastUnixNanos)}</Text></Table.Td>
            </Table.Tr>
          ))}
        </Table.Tbody>
      </Table>
    </Table.ScrollContainer>
  )
}
