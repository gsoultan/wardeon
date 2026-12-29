// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// Alerts as rows, each leading to why it was raised. Their values come from
// events, so they are rendered as text only.

import { Table, Text } from '@mantine/core'
import type { Alert } from '../gen/wardeon/v1/detection_pb'
import { time } from '../lib/format'
import { Severity } from './Severity'
import { TextLink } from './TextLink'

/** What an alert is about, in one line. */
export function about(a: Alert): string {
  if (a.many) return 'Too many at once to list apart'
  const known = a.about.filter((f) => f.value !== '')
  return known.map((f) => `${f.name} = ${f.value}`).join(', ')
}

export function AlertTable({ alerts }: { alerts: readonly Alert[] }) {
  return (
    <Table.ScrollContainer minWidth={760}>
      <Table highlightOnHover>
        <Table.Thead>
          <Table.Tr>
            <Table.Th>Severity</Table.Th>
            <Table.Th w="55%">Alert</Table.Th>
            <Table.Th>Events</Table.Th>
            <Table.Th>From</Table.Th>
            <Table.Th>Last event</Table.Th>
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {alerts.map((a) => (
            <Table.Tr key={String(a.id)}>
              <Table.Td><Severity level={a.severity} /></Table.Td>
              <Table.Td>
                <TextLink to="/alerts/$id" params={{ id: String(a.id) }} fw={500}>{a.title}</TextLink>
                <Text size="sm" c="dimmed" ff="monospace" style={{ wordBreak: 'break-all' }}>{about(a)}</Text>
              </Table.Td>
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
