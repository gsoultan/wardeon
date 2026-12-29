// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// What the rules found, the most recently active first.

import { Alert, Button, Group, Loader, SegmentedControl, Stack, Text, Title } from '@mantine/core'
import { useInfiniteQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { AlertTable } from '../components/AlertTable'
import type { Alert as Found } from '../gen/wardeon/v1/detection_pb'
import { Severity } from '../gen/wardeon/v1/ingest_pb'
import { since } from '../lib/format'
import { call, detection } from '../lib/hub'
import { useUi } from '../store/ui'

const LIMIT = 50
/** At most this many pages are held and drawn. */
const MAX_PAGES = 20

const LEVELS = [
  { value: String(Severity.UNSPECIFIED), label: 'All' },
  { value: String(Severity.MEDIUM), label: 'Medium and up' },
  { value: String(Severity.HIGH), label: 'High and up' },
  { value: String(Severity.CRITICAL), label: 'Critical' },
]

/** One of each: an alert that was active while paging can come twice. */
function once(alerts: Found[]): Found[] {
  const seen = new Set<bigint>()
  return alerts.filter((a) => !seen.has(a.id) && seen.add(a.id))
}

export default function Alerts() {
  const range = useUi((s) => s.timeRange)
  const [level, setLevel] = useState(LEVELS[0]?.value ?? '0')
  const alerts = useInfiniteQuery({
    queryKey: ['detection', 'alerts', range, level],
    queryFn: ({ signal, pageParam }) => call(() => detection.listAlerts({
      limit: LIMIT,
      minSeverity: Number(level) as Severity,
      beforeUnixNanos: pageParam,
      afterUnixNanos: since(range),
    }, { signal, timeoutMs: 10_000 })),
    initialPageParam: 0n,
    getNextPageParam: (last, pages) =>
      last.nextBeforeUnixNanos === 0n || pages.length >= MAX_PAGES ? undefined : last.nextBeforeUnixNanos,
    // Not while someone reads older pages: each would be asked for again.
    refetchInterval: (q) => ((q.state.data?.pages.length ?? 0) > 1 ? false : 30_000),
    select: (d) => once(d.pages.flatMap((p) => p.alerts)),
  })

  return (
    <Stack gap="lg">
      <Group justify="space-between">
        <Title order={1}>Alerts</Title>
        <Group gap="xs">
          {alerts.isFetching && <Loader size="xs" aria-label="Refreshing" />}
          <SegmentedControl aria-label="Lowest severity" size="xs" value={level} onChange={setLevel} data={LEVELS} />
        </Group>
      </Group>
      {alerts.isPending ? (
        <Group gap="xs"><Loader size="xs" /><Text>Loading alerts…</Text></Group>
      ) : alerts.isError ? (
        <Alert color="red" title="Alerts could not be loaded">{alerts.error.message}</Alert>
      ) : alerts.data.length === 0 ? (
        <Alert color="gray" title="No alerts in this time range">
          Every event is checked against the rules as it arrives, and what they find appears here.
        </Alert>
      ) : (
        <>
          <AlertTable alerts={alerts.data} />
          {alerts.hasNextPage && (
            <Group>
              <Button variant="default" loading={alerts.isFetchingNextPage} onClick={() => void alerts.fetchNextPage()}>Show older alerts</Button>
            </Group>
          )}
        </>
      )}
    </Stack>
  )
}
