// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// What the rules found, the most recently active first.

import { Alert, Button, Group, Loader, SegmentedControl, Stack, Text, Title } from '@mantine/core'
import { IconArrowsExchange, IconCircleCheck, IconUserCheck, IconUserShare } from '@tabler/icons-react'
import { useInfiniteQuery, useQuery } from '@tanstack/react-query'
import { useNavigate, useSearch } from '@tanstack/react-router'
import { useState } from 'react'
import { AlertTable } from '../components/AlertTable'
import { MoveDialog, type Move } from '../components/MoveDialog'
import { TextLink } from '../components/TextLink'
import { useTake, WorkDialog, type Task } from '../components/WorkDialog'
import type { Alert as Found } from '../gen/wardeon/v1/detection_pb'
import { Severity } from '../gen/wardeon/v1/ingest_pb'
import { titleOf } from '../lib/attack'
import { count, since } from '../lib/format'
import { call, detection } from '../lib/hub'
import { LEVELS, MAX_AT_ONCE, mayWork, SHOW, shown, type Show } from '../lib/work'
import { sessionQuery } from '../queryClient'
import { useUi } from '../store/ui'

const LIMIT = 50
/** At most this many pages are held and drawn. */
const MAX_PAGES = 20

const FOUND = 'Every event is checked against the rules as it arrives, and what they find appears here.'

const NONE: Record<Show, { title: string; text: string }> = {
  todo: { title: 'Nothing to do in this time range', text: FOUND },
  mine: { title: 'You look after no alert in this time range', text: 'Take one of those to do, and it appears here until it is closed.' },
  closed: { title: 'No closed alerts in this time range', text: 'An alert that somebody closed appears here, with what it turned out to be.' },
  all: { title: 'No alerts in this time range', text: FOUND },
}

/** One of each: an alert that was active while paging can come twice. */
function once(alerts: Found[]): Found[] {
  const seen = new Set<bigint>()
  return alerts.filter((a) => !seen.has(a.id) && seen.add(a.id))
}

export default function Alerts() {
  const range = useUi((s) => s.timeRange)
  const session = useQuery(sessionQuery).data?.session
  const me = session?.account ?? ''
  const works = mayWork(session?.role)
  const { technique, level: from } = useSearch({ from: '/alerts' })
  const navigate = useNavigate()
  // Whoever comes from the map or a dashboard wants to see what was counted there.
  const [show, setShow] = useState<Show>(technique === undefined && from === undefined ? 'todo' : 'all')
  const [level, setLevel] = useState(String(from ?? Severity.UNSPECIFIED))
  const [picked, pick] = useState<ReadonlySet<bigint>>(new Set())
  const [task, setTask] = useState<Task | null>(null)
  const [move, setMove] = useState<Move | null>(null)
  const none = () => pick(new Set())
  const take = useTake(me, none)
  const alerts = useInfiniteQuery({
    queryKey: ['detection', 'alerts', range, level, show, technique],
    queryFn: ({ signal, pageParam }) => call(() => detection.listAlerts({
      limit: LIMIT,
      minSeverity: Number(level) as Severity,
      beforeUnixNanos: pageParam,
      afterUnixNanos: since(range),
      ...(technique !== undefined && { technique }),
      ...shown(show, me),
    }, { signal, timeoutMs: 10_000 })),
    initialPageParam: 0n,
    getNextPageParam: (last, pages) =>
      last.nextBeforeUnixNanos === 0n || pages.length >= MAX_PAGES ? undefined : last.nextBeforeUnixNanos,
    // Not while someone reads older pages: each would be asked for again.
    refetchInterval: (q) => ((q.state.data?.pages.length ?? 0) > 1 ? false : 30_000),
    placeholderData: (before) => before,
    select: (d) => once(d.pages.flatMap((p) => p.alerts)),
  })
  // Those that were picked and are still there.
  const chosen = alerts.data?.filter((a) => picked.has(a.id)) ?? []
  const act = (what: Task['do']) => setTask({ do: what, alerts: chosen })

  return (
    <Stack gap="lg">
      <Group justify="space-between">
        <Title order={1}>Alerts</Title>
        <Group gap="xs">
          {alerts.isFetching && <Loader size="xs" aria-label="Refreshing" />}
          <SegmentedControl aria-label="Which alerts" size="xs" value={show} onChange={(v) => setShow(v as Show)} data={works ? SHOW : SHOW.filter((s) => s.value !== 'mine')} />
          <SegmentedControl aria-label="Lowest severity" size="xs" value={level} onChange={setLevel} data={LEVELS} />
        </Group>
      </Group>
      {technique !== undefined && (
        <Group gap="xs">
          <Text size="sm">Only about <TextLink to="/attack" search={{ technique }} size="sm">{titleOf(technique)}</TextLink>.</Text>
          <Button variant="default" size="xs" onClick={() => void navigate({ to: '/alerts', search: {} })}>Show every technique</Button>
        </Group>
      )}
      {take.isError && <Alert color="red" title="Nothing is taken up" role="alert" withCloseButton closeButtonLabel="Dismiss" onClose={take.reset}>{take.error.message}</Alert>}
      {alerts.isPending ? (
        <Group gap="xs"><Loader size="xs" /><Text>Loading alerts…</Text></Group>
      ) : alerts.isError ? (
        <Alert color="red" title="Alerts could not be loaded">{alerts.error.message}</Alert>
      ) : alerts.data.length === 0 ? (
        <Alert color="gray" title={NONE[show].title}>{technique === undefined ? NONE[show].text : `None of a rule that names ${titleOf(technique)}.`}</Alert>
      ) : (
        <>
          {works && (
            <Group gap="xs" role="group" aria-label="What to do about the selected alerts">
              <Button leftSection={<IconUserCheck size={16} aria-hidden />} disabled={chosen.length === 0} loading={take.isPending} onClick={() => take.take(chosen.map((a) => a.id))}>Take</Button>
              <Button variant="default" leftSection={<IconUserShare size={16} aria-hidden />} disabled={chosen.length === 0} onClick={() => act('hand')}>Hand over</Button>
              <Button variant="default" leftSection={<IconCircleCheck size={16} aria-hidden />} disabled={chosen.length === 0} onClick={() => act('close')}>Close</Button>
              <Button variant="default" leftSection={<IconArrowsExchange size={16} aria-hidden />} disabled={chosen.length === 0} onClick={() => setMove({ alerts: chosen })}>Move to an incident</Button>
              <Text size="sm" c="dimmed" role="status">{chosen.length === 0 ? 'Select alerts to work on them together.' : `${count(chosen.length, 'alert')} selected${chosen.length === MAX_AT_ONCE ? ', the most at once' : ''}.`}</Text>
            </Group>
          )}
          <AlertTable alerts={alerts.data} pick={works ? { picked: new Set(chosen.map((a) => a.id)), most: MAX_AT_ONCE, set: pick } : undefined} />
          {alerts.hasNextPage && (
            <Group>
              <Button variant="default" loading={alerts.isFetchingNextPage} onClick={() => void alerts.fetchNextPage()}>Show older alerts</Button>
            </Group>
          )}
        </>
      )}
      <WorkDialog task={task} close={() => setTask(null)} done={none} />
      <MoveDialog
        move={move}
        close={() => setMove(null)}
        done={() => {
          none()
          setMove(null)
        }}
      />
    </Stack>
  )
}
