// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// One alert: what happened, why the rule matched, and the events behind it.
// All of it but the rule's own words comes from events, so it is rendered as
// text only.

import { Alert, Badge, Breadcrumbs, Button, Card, Code, Group, List, Loader, SimpleGrid, Stack, Table, Text, Title } from '@mantine/core'
import { Code as Status } from '@connectrpc/connect'
import { IconBellOff, IconCircleCheck, IconNote, IconShieldBolt, IconUserCheck, IconUserShare } from '@tabler/icons-react'
import { useQuery } from '@tanstack/react-query'
import { useParams } from '@tanstack/react-router'
import { useState } from 'react'
import { ActionDialog, type Task as Act } from '../components/ActionDialog'
import { EventTable } from '../components/EventTable'
import { ExceptionDialog, type Task as Except } from '../components/ExceptionDialog'
import { Severity } from '../components/Severity'
import { Standing } from '../components/Standing'
import { TextLink } from '../components/TextLink'
import { useTake, WorkDialog, type Task } from '../components/WorkDialog'
import { Role } from '../gen/wardeon/v1/access_pb'
import { AlertStatus, type Alert as Found, type GetAlertResponse, type WorkEntry } from '../gen/wardeon/v1/detection_pb'
import { ApiError } from '../lib/api'
import { placeOf } from '../lib/countries'
import { count, searchFor, time } from '../lib/format'
import { call, detection } from '../lib/hub'
import { techniques } from '../lib/incidents'
import { canAsk, knownOf, respondersQuery } from '../lib/responses'
import { deed, mayWork } from '../lib/work'
import { sessionQuery } from '../queryClient'

/** An alert's number as it stands in the address. */
function parse(id: string): bigint {
  if (!/^\d{1,19}$/.test(id)) throw new ApiError('This address does not name an alert.')
  return BigInt(id)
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
        <Details alert={alert.data.alert} events={alert.data.events} history={alert.data.history} incident={alert.data.incident} exceptionFields={alert.data.exceptionFields} />
      )}
    </Stack>
  )
}

type DetailsProps = Pick<GetAlertResponse, 'events' | 'history' | 'incident' | 'exceptionFields'> & { alert: Found }

function Details({ alert: a, events, history, incident, exceptionFields }: DetailsProps) {
  const attack = techniques(a.tags)
  const known = a.about.filter((f) => f.value !== '')

  return (
    <>
      <Stack gap="xs">
        <Group gap="xs">
          <Severity level={a.severity} />
          <Text size="sm" c="dimmed">{count(a.count, 'event')} from {a.senders.join(', ')}</Text>
          <Standing work={a.work} inline />
        </Group>
        <Title order={1}>{a.title}</Title>
        <Text>{a.description}</Text>
        {incident && <Text>Part of the incident <TextLink to="/incidents/$id" params={{ id: String(incident.id) }}>{incident.title}</TextLink>{incident.alerts.length > 1 && `, with ${count(incident.alerts.length - 1, 'other alert')}`}.</Text>}
        <Work alert={a} exceptionFields={exceptionFields} />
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
                  <Table.Th w="36%" scope="row"><Text size="sm" ff="monospace" c="dimmed" style={{ wordBreak: 'break-word' }}>{f.name}</Text></Table.Th>
                  <Table.Td>
                    <TextLink to="/search" search={{ q: searchFor(f.name, f.value) }} size="sm" ff="monospace" style={{ wordBreak: 'break-all' }}>{f.value}</TextLink>
                    {placeOf(events, f.value) !== '' && <Text span size="sm" c="dimmed"> {placeOf(events, f.value)}</Text>}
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
        <Title order={2} size="h4">What was done about it</Title>
        {history.length === 0 ? (
          <Alert color="gray" title="Nothing yet">Who takes it up, hands it on or closes it, and the notes they write, appear here.</Alert>
        ) : (
          <History entries={history} />
        )}
      </Stack>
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

/** What whoever is signed in can do about the alert. */
function Work({ alert: a, exceptionFields: fields }: Pick<DetailsProps, 'alert' | 'exceptionFields'>) {
  const session = useQuery(sessionQuery).data?.session
  const me = session?.account ?? ''
  const take = useTake(me)
  const [task, setTask] = useState<Task | null>(null)
  const [except, setExcept] = useState<Except | null>(null)
  const [action, setAction] = useState<Act | null>(null)
  const hosts = useQuery({ ...respondersQuery, enabled: mayWork(session?.role) }).data?.responders ?? []
  if (!mayWork(session?.role)) return null
  const isClosed = a.work?.status === AlertStatus.CLOSED
  const isMine = a.work?.status === AlertStatus.IN_PROGRESS && a.work.owner === me
  const act = (what: Task['do']) => setTask({ do: what, alerts: [a] })

  return (
    <>
      {take.isError && <Alert color="red" title="Nothing is taken up" role="alert" withCloseButton closeButtonLabel="Dismiss" onClose={take.reset}>{take.error.message}</Alert>}
      <Group gap="xs">
        {!isMine && <Button leftSection={<IconUserCheck size={16} aria-hidden />} loading={take.isPending} onClick={() => take.take([a.id])}>{isClosed ? 'Take it up again' : 'Take'}</Button>}
        {!isClosed && <Button variant="default" leftSection={<IconUserShare size={16} aria-hidden />} onClick={() => act('hand')}>Hand over</Button>}
        {!isClosed && <Button variant="default" leftSection={<IconCircleCheck size={16} aria-hidden />} onClick={() => act('close')}>Close</Button>}
        <Button variant="default" leftSection={<IconNote size={16} aria-hidden />} onClick={() => act('note')}>Add a note</Button>
        {canAsk(hosts) && <Button variant="default" leftSection={<IconShieldBolt size={16} aria-hidden />} onClick={() => setAction({ do: 'start', alertId: a.id, known: knownOf(a, hosts) })}>Act on a host</Button>}
        {session?.role === Role.ADMIN && fields.length > 0 && <Button variant="default" leftSection={<IconBellOff size={16} aria-hidden />} onClick={() => setExcept({ do: 'add', alert: a, fields })}>Do not raise again</Button>}
      </Group>
      <WorkDialog task={task} close={() => setTask(null)} />
      <ActionDialog task={action} close={() => setAction(null)} />
      <ExceptionDialog task={except} close={() => setExcept(null)} />
    </>
  )
}

function History({ entries }: { entries: readonly WorkEntry[] }) {
  return (
    <Table.ScrollContainer minWidth={640}>
      <Table highlightOnHover>
        <Table.Thead>
          <Table.Tr>
            <Table.Th>Time</Table.Th>
            <Table.Th>Who</Table.Th>
            <Table.Th w="65%">What</Table.Th>
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {entries.map((e, i) => (
            <Table.Tr key={String(e.timeUnixNanos)}>
              <Table.Td><Text size="sm" ff="monospace" style={{ whiteSpace: 'nowrap' }}>{time(e.timeUnixNanos)}</Text></Table.Td>
              <Table.Td><Text size="sm" style={{ wordBreak: 'break-all' }}>{e.by}</Text></Table.Td>
              <Table.Td>
                <Text size="sm">{deed(entries[i - 1], e)}</Text>
                {e.note !== '' && <Text size="sm" c="dimmed" style={{ whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>{e.note}</Text>}
              </Table.Td>
            </Table.Tr>
          ))}
        </Table.Tbody>
      </Table>
    </Table.ScrollContainer>
  )
}
