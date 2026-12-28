// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { Alert, Card, Group, Loader, SimpleGrid, Stack, Text, Title } from '@mantine/core'
import { useQuery } from '@tanstack/react-query'
import { getText } from '../lib/api'

export default function Overview() {
  const health = useQuery({
    queryKey: ['healthz'],
    queryFn: ({ signal }) => getText('/healthz', signal),
    refetchInterval: 30_000,
  })
  const version = useQuery({ queryKey: ['version'], queryFn: ({ signal }) => getText('/version', signal) })

  return (
    <Stack gap="lg">
      <Title order={1}>Overview</Title>
      <SimpleGrid cols={{ base: 1, sm: 2, lg: 3 }}>
        <Card withBorder>
          <Text size="sm" c="dimmed">Hub</Text>
          {health.isPending ? (
            <Group gap="xs" mt="xs"><Loader size="xs" /><Text>Checking…</Text></Group>
          ) : health.isError ? (
            <Alert color="red" mt="xs" title="Hub not reachable">{health.error.message}</Alert>
          ) : (
            <Text fw={600} size="xl" mt="xs">{health.data === 'ok' ? 'Healthy' : 'Not healthy'}</Text>
          )}
        </Card>
        <Card withBorder>
          <Text size="sm" c="dimmed">Version</Text>
          <Text fw={600} size="xl" mt="xs" ff="monospace">{version.data ?? '—'}</Text>
        </Card>
        <Card withBorder>
          <Text size="sm" c="dimmed">Incidents</Text>
          <Text mt="xs">No incidents yet. Detection arrives with storage in phase 1.</Text>
        </Card>
      </SimpleGrid>
    </Stack>
  )
}
