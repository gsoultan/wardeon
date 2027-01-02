// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// Alerts that belong together, the incident that changed last first.

import { Alert, Button, Group, Loader, SegmentedControl, Stack, Table, Text, Title } from '@mantine/core'
import { useInfiniteQuery, useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { Severity as Level } from '../components/Severity'
import { Standing } from '../components/Standing'
import { TextLink } from '../components/TextLink'
import type { Incident } from '../gen/wardeon/v1/detection_pb'
import type { Severity } from '../gen/wardeon/v1/ingest_pb'
import { since, time } from '../lib/format'
import { call, detection } from '../lib/hub'
import { involved } from '../lib/incidents'
import { LEVELS, mayWork, SHOW, shown, type Show } from '../lib/work'
import { sessionQuery } from '../queryClient'
import { useUi } from '../store/ui'

const LIMIT = 50
/** At most this many pages are held and drawn. */
const MAX_PAGES = 20

const FOUND = 'Alerts of different rules about the same address, host or account are put together here as they are raised.'

const NONE: Record<Show, { title: string; text: string }> = {
  todo: { title: 'Nothing to do in this time range', text: FOUND },
  mine: { title: 'You look after no incident in this time range', text: 'Take one of those to do, and it appears here until all its alerts are closed.' },
  closed: { title: 'No closed incidents in this time range', text: 'An incident appears here once all its alerts are closed.' },
  all: { title: 'No incidents in this time range', text: FOUND },
}

/** One of each: an incident that changed while paging can come twice. */
function once(incidents: Incident[]): Incident[] {
  const seen = new Set<bigint>()
  return incidents.filter((i) => !seen.has(i.id) && seen.add(i.id))
}

export default function Incidents() {
  const range = useUi((s) => s.timeRange)
  const session = useQuery(sessionQuery).data?.session
  const me = session?.account ?? ''
  const [show, setShow] = useState<Show>('todo')
  const [level, setLevel] = useState(LEVELS[0]?.value ?? '0')
  const incidents = useInfiniteQuery({
    queryKey: ['detection', 'incidents', range, level, show],
    queryFn: ({ signal, pageParam }) => call(() => detection.listIncidents({
      limit: LIMIT,
      minSeverity: Number(level) as Severity,
      beforeUnixNanos: pageParam,
      afterUnixNanos: since(range),
      ...shown(show, me),
    }, { signal, timeoutMs: 10_000 })),
    initialPageParam: 0n,
    getNextPageParam: (last, pages) =>
      last.nextBeforeUnixNanos === 0n || pages.length >= MAX_PAGES ? undefined : last.nextBeforeUnixNanos,
    // Not while someone reads older pages: each would be asked for again.
    refetchInterval: (q) => ((q.state.data?.pages.length ?? 0) > 1 ? false : 30_000),
    placeholderData: (before) => before,
    select: (d) => once(d.pages.flatMap((p) => p.incidents)),
  })

  return (
    <Stack gap="lg">
      <Group justify="space-between">
        <Title order={1}>Incidents</Title>
        <Group gap="xs">
          {incidents.isFetching && <Loader size="xs" aria-label="Refreshing" />}
          <SegmentedControl aria-label="Which incidents" size="xs" value={show} onChange={(v) => setShow(v as Show)} data={mayWork(session?.role) ? SHOW : SHOW.filter((s) => s.value !== 'mine')} />
          <SegmentedControl aria-label="Lowest severity" size="xs" value={level} onChange={setLevel} data={LEVELS} />
        </Group>
      </Group>
      {incidents.isPending ? (
        <Group gap="xs"><Loader size="xs" /><Text>Loading incidents…</Text></Group>
      ) : incidents.isError ? (
        <Alert color="red" title="Incidents could not be loaded">{incidents.error.message}</Alert>
      ) : incidents.data.length === 0 ? (
        <Alert color="gray" title={NONE[show].title}>{NONE[show].text}</Alert>
      ) : (
        <>
          <Rows incidents={incidents.data} />
          {incidents.hasNextPage && (
            <Group>
              <Button variant="default" loading={incidents.isFetchingNextPage} onClick={() => void incidents.fetchNextPage()}>Show older incidents</Button>
            </Group>
          )}
        </>
      )}
    </Stack>
  )
}

function Rows({ incidents }: { incidents: readonly Incident[] }) {
  return (
    <Table.ScrollContainer minWidth={860}>
      <Table highlightOnHover>
        <Table.Thead>
          <Table.Tr>
            <Table.Th>Severity</Table.Th>
            <Table.Th w="55%">Incident</Table.Th>
            <Table.Th>Status</Table.Th>
            <Table.Th>Alerts</Table.Th>
            <Table.Th>Last alert</Table.Th>
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {incidents.map((i) => (
            <Table.Tr key={String(i.id)}>
              <Table.Td><Level level={i.severity} /></Table.Td>
              <Table.Td>
                <TextLink to="/incidents/$id" params={{ id: String(i.id) }} fw={500}>{i.title}</TextLink>
                <Text size="sm" c="dimmed" ff="monospace" style={{ wordBreak: 'break-all' }}>{involved(i)}</Text>
              </Table.Td>
              <Table.Td><Standing work={i.work} /></Table.Td>
              <Table.Td>
                <Text size="sm">{i.alerts.length.toLocaleString()}</Text>
                {i.left > 0 && i.left < i.alerts.length && <Text size="sm" c="dimmed" style={{ whiteSpace: 'nowrap' }}>{i.left.toLocaleString()} open</Text>}
              </Table.Td>
              <Table.Td><Text size="sm" ff="monospace" style={{ whiteSpace: 'nowrap' }}>{time(i.lastUnixNanos)}</Text></Table.Td>
            </Table.Tr>
          ))}
        </Table.Tbody>
      </Table>
    </Table.ScrollContainer>
  )
}
