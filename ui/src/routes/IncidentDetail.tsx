// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// One incident: its course in order of time, what its alerts are about, and
// the alerts themselves. All of it but the titles of rules comes from events
// and notes, so it is rendered as text only.

import { Alert, Badge, Breadcrumbs, Button, Card, Group, Loader, SimpleGrid, Stack, Table, Text, Timeline, Title } from '@mantine/core'
import { Code as Status } from '@connectrpc/connect'
import { IconArrowsExchange, IconCircleCheck, IconNote, IconUserCheck, IconUserShare } from '@tabler/icons-react'
import { useQuery } from '@tanstack/react-query'
import { useNavigate, useParams } from '@tanstack/react-router'
import { useState } from 'react'
import { about, AlertTable } from '../components/AlertTable'
import { MoveDialog, type Move } from '../components/MoveDialog'
import { Severity } from '../components/Severity'
import { Standing } from '../components/Standing'
import { TextLink } from '../components/TextLink'
import { useTake, WorkDialog, type Task } from '../components/WorkDialog'
import { AlertStatus, type Alert as Found, type GetIncidentResponse, type Incident } from '../gen/wardeon/v1/detection_pb'
import { ApiError } from '../lib/api'
import { count, searchFor, SEVERITY, time } from '../lib/format'
import { call, detection } from '../lib/hub'
import { course, grouped, isStill, techniques, type Step } from '../lib/incidents'
import { MAX_AT_ONCE, mayWork } from '../lib/work'
import { sessionQuery } from '../queryClient'

/** An incident's number as it stands in the address. */
function parse(id: string): bigint {
  if (!/^\d{1,19}$/.test(id)) throw new ApiError('This address does not name an incident.')
  return BigInt(id)
}

export default function IncidentDetail() {
  const { id } = useParams({ from: '/incidents/$id' })
  const incident = useQuery({
    queryKey: ['detection', 'incident', id],
    queryFn: ({ signal }) => call(() => detection.getIncident({ id: parse(id) }, { signal, timeoutMs: 10_000 }), [Status.NotFound]),
    refetchInterval: 30_000,
  })

  return (
    <Stack gap="lg">
      <Breadcrumbs>
        <TextLink to="/incidents" size="sm">Incidents</TextLink>
        <Text size="sm" c="dimmed">Details</Text>
      </Breadcrumbs>
      {incident.isPending ? (
        <Group gap="xs"><Loader size="xs" /><Text>Loading the incident…</Text></Group>
      ) : incident.isError ? (
        <Alert color="red" title="The incident could not be loaded">{incident.error.message}</Alert>
      ) : incident.data.incident === undefined ? (
        <Alert color="gray" title="No such incident">Its alerts may have been moved elsewhere.</Alert>
      ) : (
        <Details key={id} incident={incident.data.incident} alerts={incident.data.alerts} history={incident.data.history} />
      )}
    </Stack>
  )
}

type DetailsProps = Pick<GetIncidentResponse, 'alerts' | 'history'> & { incident: Incident }

function Details({ incident: i, alerts, history }: DetailsProps) {
  const attack = techniques(i.tags)
  const steps = course(alerts, history)
  // An alert goes on counting after it joined.
  const last = alerts.reduce((t, a) => (a.lastUnixNanos > t ? a.lastUnixNanos : t), i.lastUnixNanos)

  return (
    <>
      <Stack gap="xs">
        <Group gap="xs">
          <Severity level={i.severity} />
          <Text size="sm" c="dimmed">{count(i.alerts.length, 'alert')}{i.left > 0 && i.left < i.alerts.length && `, ${i.left.toLocaleString()} open`}</Text>
          <Standing work={i.work} inline />
        </Group>
        <Title order={1}>{i.title}</Title>
        <Text>{i.byHand ? `Somebody chose which alerts are part of this incident.${i.left > 0 ? ' The hub adds more that go with them.' : ''}` : 'The hub put these alerts together: they are about the same address within a day, or the same host or account within an hour.'}</Text>
        <Work alerts={alerts} />
      </Stack>
      <SimpleGrid cols={{ base: 1, lg: 2 }}>
        <Card withBorder>
          <Title order={2} size="h4">What happened</Title>
          <Timeline active={steps.length} bulletSize={16} lineWidth={2} mt="xs">
            {steps.map(entry)}
          </Timeline>
        </Card>
        <Card withBorder>
          <Title order={2} size="h4">What it is about</Title>
          <Table layout="fixed" withRowBorders={false} verticalSpacing={4} mt="xs">
            <Table.Tbody>
              {grouped(i.involves).map(([name, values]) => (
                <Table.Tr key={name}>
                  <Table.Th w="36%" scope="row"><Text size="sm" ff="monospace" c="dimmed" style={{ wordBreak: 'break-word' }}>{name}</Text></Table.Th>
                  <Table.Td>
                    {values.map((v) => (
                      <div key={v}><TextLink to="/search" search={{ q: searchFor(name, v) }} size="sm" ff="monospace" style={{ wordBreak: 'break-all' }}>{v}</TextLink></div>
                    ))}
                  </Table.Td>
                </Table.Tr>
              ))}
              <Table.Tr>
                <Table.Th w="36%" scope="row"><Text size="sm" c="dimmed">First event</Text></Table.Th>
                <Table.Td><Text size="sm" ff="monospace">{time(i.firstUnixNanos)}</Text></Table.Td>
              </Table.Tr>
              <Table.Tr>
                <Table.Th w="36%" scope="row"><Text size="sm" c="dimmed">Last event</Text></Table.Th>
                <Table.Td><Text size="sm" ff="monospace">{time(last)}</Text></Table.Td>
              </Table.Tr>
              {attack.length > 0 && (
                <Table.Tr>
                  <Table.Th w="36%" scope="row"><Text size="sm" c="dimmed">MITRE ATT&amp;CK</Text></Table.Th>
                  <Table.Td><Group gap={4}>{attack.map((t) => <Badge key={t} variant="outline" color="teal" tt="none">{t}</Badge>)}</Group></Table.Td>
                </Table.Tr>
              )}
            </Table.Tbody>
          </Table>
        </Card>
      </SimpleGrid>
      <Stack gap="xs">
        <Title order={2} size="h4">Its alerts</Title>
        {alerts.length === 0 ? (
          <Alert color="gray" title="The alerts are gone">They were deleted to keep the hub within its limits.</Alert>
        ) : (
          <>
            {alerts.length < i.alerts.length && <Text size="sm" c="dimmed">{alerts.length.toLocaleString()} of {i.alerts.length.toLocaleString()}. The others were deleted to keep the hub within its limits.</Text>}
            <Parts incident={i} alerts={alerts} />
          </>
        )}
      </Stack>
    </>
  )
}

/**
 * One step of the course. Its dot has the colour of the alert, and is
 * gray for what somebody did. Not a component: the timeline looks at its own items.
 */
function entry(s: Step, key: number) {
  if ('alert' in s) {
    const { alert: a } = s
    return (
      <Timeline.Item key={key} color={SEVERITY[a.severity].color} title={<TextLink to="/alerts/$id" params={{ id: String(a.id) }} fw={500}>{a.title}</TextLink>}>
        <Text size="sm" c="dimmed" ff="monospace" style={{ wordBreak: 'break-all' }}>{about(a)}</Text>
        <Text size="sm" c="dimmed"><Text span inherit ff="monospace">{time(s.at)}</Text>, {count(a.count, 'event')} from {a.senders.join(', ')}</Text>
      </Timeline.Item>
    )
  }
  return (
    <Timeline.Item key={key} color="gray" title={<Text inherit span style={{ wordBreak: 'break-word' }}>{s.did}</Text>}>
      {s.note !== '' && <Text size="sm" c="dimmed" style={{ whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>{s.note}</Text>}
      <Text size="sm" c="dimmed" style={{ wordBreak: 'break-word' }}><Text span inherit ff="monospace">{time(s.at)}</Text>, {s.by}, about {s.about}</Text>
    </Timeline.Item>
  )
}

/** What whoever is signed in can do about all its alerts at once. */
function Work({ alerts }: { alerts: readonly Found[] }) {
  const session = useQuery(sessionQuery).data?.session
  const me = session?.account ?? ''
  const take = useTake(me)
  const [task, setTask] = useState<Task | null>(null)
  if (!mayWork(session?.role) || alerts.length === 0) return null
  const open = alerts.filter((a) => a.work?.status !== AlertStatus.CLOSED)
  const isClosed = open.length === 0
  const isMine = !isClosed && open.every((a) => a.work?.status === AlertStatus.IN_PROGRESS && a.work.owner === me)
  // Those that are closed stay so, until all of them are.
  const all = isClosed ? alerts : open
  const act = (what: Task['do']) => setTask({ do: what, alerts: all })

  return (
    <>
      {take.isError && <Alert color="red" title="Nothing is taken up" role="alert" withCloseButton closeButtonLabel="Dismiss" onClose={take.reset}>{take.error.message}</Alert>}
      <Group gap="xs">
        {!isMine && <Button leftSection={<IconUserCheck size={16} aria-hidden />} loading={take.isPending} onClick={() => take.take(all.map((a) => a.id))}>{isClosed ? 'Take it up again' : 'Take'}</Button>}
        {!isClosed && <Button variant="default" leftSection={<IconUserShare size={16} aria-hidden />} onClick={() => act('hand')}>Hand over</Button>}
        {!isClosed && <Button variant="default" leftSection={<IconCircleCheck size={16} aria-hidden />} onClick={() => act('close')}>Close</Button>}
        <Button variant="default" leftSection={<IconNote size={16} aria-hidden />} onClick={() => act('note')}>Add a note</Button>
      </Group>
      <WorkDialog task={task} close={() => setTask(null)} />
    </>
  )
}

/** Its alerts, of which some can be moved elsewhere. */
function Parts({ incident: i, alerts }: { incident: Incident; alerts: readonly Found[] }) {
  const navigate = useNavigate()
  const session = useQuery(sessionQuery).data?.session
  const works = mayWork(session?.role)
  const [picked, pick] = useState<ReadonlySet<bigint>>(new Set())
  const [move, setMove] = useState<Move | null>(null)
  const chosen = alerts.filter((a) => picked.has(a.id))
  const moved = (to: Incident | undefined) => {
    pick(new Set())
    setMove(null)
    if (to) void navigate({ to: '/incidents/$id', params: { id: String(to.id) } })
    // What is left may be no incident any more.
    else if (!isStill(i, alerts.filter((a) => !picked.has(a.id)))) void navigate({ to: '/incidents' })
  }

  return (
    <>
      {works && (
        <Group gap="xs" role="group" aria-label="What to do about the selected alerts">
          <Button variant="default" leftSection={<IconArrowsExchange size={16} aria-hidden />} disabled={chosen.length === 0} onClick={() => setMove({ alerts: chosen, from: i.id })}>Move</Button>
          <Text size="sm" c="dimmed" role="status">{chosen.length === 0 ? 'Select alerts that belong elsewhere.' : `${count(chosen.length, 'alert')} selected${chosen.length === MAX_AT_ONCE ? ', the most at once' : ''}.`}</Text>
        </Group>
      )}
      <AlertTable alerts={alerts} pick={works ? { picked: new Set(chosen.map((a) => a.id)), most: MAX_AT_ONCE, set: pick } : undefined} />
      <MoveDialog move={move} close={() => setMove(null)} done={moved} />
    </>
  )
}
