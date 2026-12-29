// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// The newest events the hub holds.

import { Alert, Button, Group, Loader, Stack, Text, Title } from '@mantine/core'
import { useQuery } from '@tanstack/react-query'
import { EventTable } from '../components/EventTable'
import { since } from '../lib/format'
import { call, hub } from '../lib/hub'
import { useUi } from '../store/ui'

/** At most this many rows are held and drawn. */
const LIMIT = 200

export default function Events() {
  const range = useUi((s) => s.timeRange)
  const recent = useQuery({
    queryKey: ['hub', 'recent', range],
    queryFn: ({ signal }) => call(() => hub.searchEvents({ limit: LIMIT, afterUnixNanos: since(range) }, { signal, timeoutMs: 10_000 })),
    // Polled only while the page is open and the tab visible.
    refetchInterval: 30_000,
    select: (r) => r.events.slice(0, LIMIT),
  })

  return (
    <Stack gap="lg">
      <Group justify="space-between">
        <Title order={1}>Live events</Title>
        <Button variant="default" size="xs" loading={recent.isFetching} onClick={() => void recent.refetch()}>Refresh</Button>
      </Group>
      {recent.isPending ? (
        <Group gap="xs"><Loader size="xs" /><Text>Loading events…</Text></Group>
      ) : recent.isError ? (
        <Alert color="red" title="Events could not be loaded">{recent.error.message}</Alert>
      ) : recent.data.length === 0 ? (
        <Alert color="gray" title="No events in this time range">
          Start an agent with WARDEON_AGENT_FILES or the journal, or point Gateon at this hub, and events appear here.
        </Alert>
      ) : (
        <EventTable events={recent.data} />
      )}
    </Stack>
  )
}
