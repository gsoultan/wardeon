// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// All dashboards: those that come with Wardeon, and those people made.

import { Alert, Button, Group, Loader, Stack, Table, Text, Title } from '@mantine/core'
import { IconPlus } from '@tabler/icons-react'
import { useQuery } from '@tanstack/react-query'
import { useNavigate } from '@tanstack/react-router'
import { TextLink } from '../components/TextLink'
import type { Dashboard } from '../gen/wardeon/v1/dashboard_pb'
import { DASHBOARDS, MAX_DASHBOARDS } from '../lib/dashboards'
import { ago, count, time } from '../lib/format'
import { call, dashboards } from '../lib/hub'
import { mayWork } from '../lib/work'
import { sessionQuery } from '../queryClient'

export default function Dashboards() {
  const navigate = useNavigate()
  const mayChange = mayWork(useQuery(sessionQuery).data?.session?.role)
  const list = useQuery({
    queryKey: [...DASHBOARDS, 'list'],
    queryFn: ({ signal }) => call(() => dashboards.listDashboards({}, { signal, timeoutMs: 10_000 })),
  })
  const rows = list.data?.dashboards ?? []

  return (
    <Stack gap="lg">
      <Group justify="space-between">
        <Title order={1}>Dashboards</Title>
        <Group gap="xs">
          {list.isFetching && <Loader size="xs" aria-label="Refreshing" />}
          {mayChange && <Button leftSection={<IconPlus size={16} aria-hidden />} disabled={rows.filter((d) => !d.builtIn).length >= MAX_DASHBOARDS} onClick={() => void navigate({ to: '/dashboards/new', search: {} })}>Add a dashboard</Button>}
        </Group>
      </Group>
      {list.data !== undefined && list.data.unreadable > 0 && (
        <Alert color="yellow" title={`${count(list.data.unreadable, 'dashboard')} cannot be used`}>This version of Wardeon cannot read them. They are kept for a newer one.</Alert>
      )}
      {list.isPending ? (
        <Group gap="xs"><Loader size="xs" /><Text>Loading dashboards…</Text></Group>
      ) : list.isError ? (
        <Alert color="red" title="Dashboards could not be loaded">{list.error.message}</Alert>
      ) : rows.length === 0 ? (
        <Alert color="gray" title="No dashboards">{mayChange ? 'Add one, and everybody who can sign in sees it.' : 'An analyst or an administrator can add one.'}</Alert>
      ) : (
        <>
          <Text size="sm" c="dimmed">{count(rows.length, 'dashboard')}. Everybody who can sign in sees all of them. They show the time range chosen at the top.</Text>
          <DashboardTable rows={rows} />
        </>
      )}
    </Stack>
  )
}

function DashboardTable({ rows }: { rows: readonly Dashboard[] }) {
  return (
    <Table.ScrollContainer minWidth={560}>
      <Table highlightOnHover>
        <Table.Thead>
          <Table.Tr>
            <Table.Th w="70%">Dashboard</Table.Th>
            <Table.Th>From</Table.Th>
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {rows.map((d) => (
            <Table.Tr key={d.id}>
              <Table.Td>
                <TextLink to="/dashboards/$id" params={{ id: d.id }} fw={500} style={{ wordBreak: 'break-word' }}>{d.name}</TextLink>
                {d.description !== '' && <Text size="sm" c="dimmed" style={{ wordBreak: 'break-word' }}>{d.description}</Text>}
              </Table.Td>
              <Table.Td>{d.builtIn ? <Text size="sm">Comes with Wardeon</Text> : <Text size="sm" title={time(d.changedUnixNanos)}>{d.changedBy}, {ago(d.changedUnixNanos)}</Text>}</Table.Td>
            </Table.Tr>
          ))}
        </Table.Tbody>
      </Table>
    </Table.ScrollContainer>
  )
}
