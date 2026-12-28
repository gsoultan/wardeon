// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { Alert, Card, Group, Loader, SimpleGrid, Stack, Text, Title } from '@mantine/core'
import { useQuery } from '@tanstack/react-query'
import { call, hub } from '../lib/hub'

export default function Overview() {
  // One call answers health, version and size; polled slowly, and only
  // while the tab is visible (TanStack Query's default), to keep the hub idle.
  const status = useQuery({
    queryKey: ['hub', 'status'],
    queryFn: ({ signal }) => call(() => hub.getStatus({}, { signal, timeoutMs: 5_000 })),
    refetchInterval: 30_000,
  })

  return (
    <Stack gap="lg">
      <Title order={1}>Overview</Title>
      <SimpleGrid cols={{ base: 1, sm: 2, lg: 3 }}>
        <Card withBorder>
          <Text size="sm" c="dimmed">Hub</Text>
          {status.isPending ? (
            <Group gap="xs" mt="xs"><Loader size="xs" /><Text>Checking…</Text></Group>
          ) : status.isError ? (
            <Alert color="red" mt="xs" title="Hub not reachable">{status.error.message}</Alert>
          ) : (
            <Text fw={600} size="xl" mt="xs">
              {status.data.healthy ? 'Healthy' : 'Not healthy'}
              <Text span size="sm" c="dimmed" ml="xs">
                {status.data.workers} worker{status.data.workers === 1 ? '' : 's'}
              </Text>
            </Text>
          )}
        </Card>
        <Card withBorder>
          <Text size="sm" c="dimmed">Version</Text>
          <Text fw={600} size="xl" mt="xs" ff="monospace">{status.data?.version ?? '—'}</Text>
        </Card>
        <Card withBorder>
          <Text size="sm" c="dimmed">Events received</Text>
          <Text fw={600} size="xl" mt="xs">{status.data ? status.data.eventsReceived.toLocaleString() : '—'}</Text>
          {status.data && status.data.batchesRefused > 0n && (
            <Text size="sm" c="red" mt={4}>{status.data.batchesRefused.toLocaleString()} batches refused as malformed</Text>
          )}
        </Card>
        <Card withBorder>
          <Text size="sm" c="dimmed">Incidents</Text>
          <Text mt="xs">No incidents yet. Detection arrives with storage in phase 1.</Text>
        </Card>
      </SimpleGrid>
    </Stack>
  )
}
