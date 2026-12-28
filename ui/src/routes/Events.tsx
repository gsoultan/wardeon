// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// The newest events the hub holds. Everything shown here was written by a
// host or a client an attacker may control, so it is rendered as text only:
// React escapes it, and nothing here passes it to HTML or markdown.

import { Alert, Badge, Code, Group, Loader, Stack, Table, Text, Title } from '@mantine/core'
import { useQuery } from '@tanstack/react-query'
import { Severity, type Event } from '../gen/wardeon/v1/ingest_pb'
import { call, hub } from '../lib/hub'

/** At most this many rows are held and drawn, whatever the hub returns. */
const LIMIT = 200

const SEVERITY: Record<Severity, { label: string; color: string }> = {
  [Severity.UNSPECIFIED]: { label: 'info', color: 'gray' },
  [Severity.INFO]: { label: 'info', color: 'gray' },
  [Severity.LOW]: { label: 'low', color: 'blue' },
  [Severity.MEDIUM]: { label: 'medium', color: 'yellow' },
  [Severity.HIGH]: { label: 'high', color: 'orange' },
  [Severity.CRITICAL]: { label: 'critical', color: 'red' },
}

function time(e: Event): string {
  return new Date(Number(e.timeUnixNanos / 1_000_000n)).toLocaleString()
}

function host(e: Event): string {
  return e.fields.find((f) => f.name === 'host.name')?.value ?? '—'
}

export default function Events() {
  const recent = useQuery({
    queryKey: ['hub', 'recent'],
    queryFn: ({ signal }) => call(() => hub.listRecentEvents({ limit: LIMIT }, { signal, timeoutMs: 5_000 })),
    // Polled only while the page is open and the tab visible.
    refetchInterval: 5_000,
    select: (r) => r.events.slice(0, LIMIT),
  })

  return (
    <Stack gap="lg">
      <Group justify="space-between">
        <Title order={1}>Live events</Title>
        {recent.isFetching && <Loader size="xs" aria-label="Refreshing" />}
      </Group>
      {recent.isPending ? (
        <Group gap="xs"><Loader size="xs" /><Text>Loading events…</Text></Group>
      ) : recent.isError ? (
        <Alert color="red" title="Events could not be loaded">{recent.error.message}</Alert>
      ) : recent.data.length === 0 ? (
        <Alert color="gray" title="No events yet">
          Start an agent with WARDEON_AGENT_FILES or the journal, or point Gateon at this hub, and events appear here.
        </Alert>
      ) : (
        <Table striped highlightOnHover stickyHeader>
          <Table.Thead>
            <Table.Tr>
              <Table.Th>Time</Table.Th>
              <Table.Th>Severity</Table.Th>
              <Table.Th>Host</Table.Th>
              <Table.Th>Source</Table.Th>
              <Table.Th>Message</Table.Th>
            </Table.Tr>
          </Table.Thead>
          <Table.Tbody>
            {recent.data.map((e, i) => (
              <Table.Tr key={`${e.timeUnixNanos}-${i}`}>
                <Table.Td><Text size="sm" ff="monospace" style={{ whiteSpace: 'nowrap' }}>{time(e)}</Text></Table.Td>
                <Table.Td><Badge variant="light" color={SEVERITY[e.severity].color}>{SEVERITY[e.severity].label}</Badge></Table.Td>
                <Table.Td><Text size="sm">{host(e)}</Text></Table.Td>
                <Table.Td><Text size="sm">{e.source}</Text></Table.Td>
                <Table.Td>
                  <Code block style={{ whiteSpace: 'pre-wrap', wordBreak: 'break-all' }}>{e.message}</Code>
                  {e.lost > 0 && <Text size="xs" c="dimmed">{e.lost} part{e.lost === 1 ? '' : 's'} cut to fit limits</Text>}
                </Table.Td>
              </Table.Tr>
            ))}
          </Table.Tbody>
        </Table>
      )}
    </Stack>
  )
}
