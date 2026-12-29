// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// One alert: what happened, why the rule matched, and the events behind it.
// All of it but the rule's own words comes from events, so it is rendered as
// text only.

import { Alert, Badge, Breadcrumbs, Card, Code, Group, List, Loader, SimpleGrid, Stack, Table, Text, Title } from '@mantine/core'
import { Code as Status } from '@connectrpc/connect'
import { useQuery } from '@tanstack/react-query'
import { useParams } from '@tanstack/react-router'
import { EventTable } from '../components/EventTable'
import { Severity } from '../components/Severity'
import { TextLink } from '../components/TextLink'
import type { Alert as Found, GetAlertResponse } from '../gen/wardeon/v1/detection_pb'
import { ApiError } from '../lib/api'
import { count, searchFor, time } from '../lib/format'
import { call, detection } from '../lib/hub'

/** An alert's number as it stands in the address. */
function parse(id: string): bigint {
  if (!/^\d{1,19}$/.test(id)) throw new ApiError('This address does not name an alert.')
  return BigInt(id)
}

/** ATT&CK techniques among the tags, such as T1110.001. */
function techniques(a: Found): string[] {
  return a.tags.filter((t) => /^attack\.t\d{4}(\.\d{3})?$/.test(t)).map((t) => t.slice('attack.'.length).toUpperCase())
}

export default function AlertDetail() {
  const { id } = useParams({ from: '/alerts/$id' })
  const alert = useQuery({
    queryKey: ['detection', 'alert', id],
    queryFn: ({ signal }) => call(() => detection.getAlert({ id: parse(id) }, { signal, timeoutMs: 10_000 }), [Status.NotFound]),
    refetchInterval: 30_000,
  })

  return (
    <Stack gap="lg">
      <Breadcrumbs>
        <TextLink to="/alerts" size="sm">Alerts</TextLink>
        <Text size="sm" c="dimmed">Details</Text>
      </Breadcrumbs>
      {alert.isPending ? (
        <Group gap="xs"><Loader size="xs" /><Text>Loading the alert…</Text></Group>
      ) : alert.isError ? (
        <Alert color="red" title="The alert could not be loaded">{alert.error.message}</Alert>
      ) : alert.data.alert === undefined ? (
        <Alert color="gray" title="No such alert">It may have been deleted since.</Alert>
      ) : (
        <Details alert={alert.data.alert} events={alert.data.events} />
      )}
    </Stack>
  )
}

function Details({ alert: a, events }: { alert: Found; events: GetAlertResponse['events'] }) {
  const attack = techniques(a)
  const known = a.about.filter((f) => f.value !== '')

  return (
    <>
      <Stack gap="xs">
        <Group gap="xs">
          <Severity level={a.severity} />
          <Text size="sm" c="dimmed">{count(a.count, 'event')} from {a.senders.join(', ')}</Text>
        </Group>
        <Title order={1}>{a.title}</Title>
        <Text>{a.description}</Text>
      </Stack>
      <SimpleGrid cols={{ base: 1, lg: 2 }}>
        <Card withBorder>
          <Title order={2} size="h4">Why the rule matched</Title>
          <Table layout="fixed" mt="xs">
            <Table.Thead>
              <Table.Tr>
                <Table.Th w="28%">Field</Table.Th>
                <Table.Th>Value</Table.Th>
                <Table.Th w="32%">What the rule looks for</Table.Th>
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {a.matched.map((m, i) => (
                <Table.Tr key={i}>
                  <Table.Td><Text size="sm" ff="monospace" style={{ wordBreak: 'break-all' }}>{m.field}</Text></Table.Td>
                  <Table.Td><Code block style={{ whiteSpace: 'pre-wrap', wordBreak: 'break-all' }}>{m.value}</Code></Table.Td>
                  <Table.Td><Text size="sm" ff="monospace" style={{ wordBreak: 'break-word' }}>{m.test}</Text></Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
          <Text size="sm" c="dimmed" mt="xs">From the latest event. Rule <Text span ff="monospace">{a.ruleId}</Text></Text>
        </Card>
        <Card withBorder>
          <Title order={2} size="h4">What it is about</Title>
          <Table layout="fixed" withRowBorders={false} verticalSpacing={4} mt="xs">
            <Table.Tbody>
              {a.many && (
                <Table.Tr>
                  <Table.Td colSpan={2}><Text size="sm">The rule matched about too many things at once to list each, so this alert counts the rest together.</Text></Table.Td>
                </Table.Tr>
              )}
              {known.map((f) => (
                <Table.Tr key={f.name}>
                  <Table.Th w="36%" scope="row"><Text size="sm" ff="monospace" c="dimmed">{f.name}</Text></Table.Th>
                  <Table.Td>
                    <TextLink to="/search" search={{ q: searchFor(f.name, f.value) }} size="sm" ff="monospace" style={{ wordBreak: 'break-all' }}>{f.value}</TextLink>
                  </Table.Td>
                </Table.Tr>
              ))}
              <Table.Tr>
                <Table.Th w="36%" scope="row"><Text size="sm" c="dimmed">First event</Text></Table.Th>
                <Table.Td><Text size="sm" ff="monospace">{time(a.firstUnixNanos)}</Text></Table.Td>
              </Table.Tr>
              <Table.Tr>
                <Table.Th w="36%" scope="row"><Text size="sm" c="dimmed">Last event</Text></Table.Th>
                <Table.Td><Text size="sm" ff="monospace">{time(a.lastUnixNanos)}</Text></Table.Td>
              </Table.Tr>
              {attack.length > 0 && (
                <Table.Tr>
                  <Table.Th w="36%" scope="row"><Text size="sm" c="dimmed">MITRE ATT&amp;CK</Text></Table.Th>
                  <Table.Td><Group gap={4}>{attack.map((t) => <Badge key={t} variant="outline" color="teal" tt="none">{t}</Badge>)}</Group></Table.Td>
                </Table.Tr>
              )}
            </Table.Tbody>
          </Table>
          {a.falsePositives.length > 0 && (
            <>
              <Text size="sm" fw={500} mt="sm">What else may cause it</Text>
              <List size="sm">{a.falsePositives.map((f) => <List.Item key={f}>{f}</List.Item>)}</List>
            </>
          )}
        </Card>
      </SimpleGrid>
      <Stack gap="xs">
        <Title order={2} size="h4">Events behind it</Title>
        {events.length === 0 ? (
          <Alert color="gray" title="The events are gone">They were deleted to keep the hub within its limits. What the alert says of them stays.</Alert>
        ) : (
          <>
            {a.count > BigInt(events.length) && <Text size="sm" c="dimmed">The latest {events.length} of {a.count.toLocaleString()}.</Text>}
            <EventTable events={events} />
          </>
        )}
      </Stack>
    </>
  )
}
