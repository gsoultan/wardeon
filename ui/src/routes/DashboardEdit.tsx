// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// Changing a dashboard that somebody made.

import { Code as Status } from '@connectrpc/connect'
import { Alert, Breadcrumbs, Group, Loader, Stack, Text, Title } from '@mantine/core'
import { useQuery } from '@tanstack/react-query'
import { useParams } from '@tanstack/react-router'
import { DashboardForm } from '../components/DashboardForm'
import { TextLink } from '../components/TextLink'
import { DASHBOARDS } from '../lib/dashboards'
import { call, dashboards } from '../lib/hub'
import { mayWork } from '../lib/work'
import { sessionQuery } from '../queryClient'

export default function DashboardEdit() {
  const { id } = useParams({ from: '/dashboards/$id/change' })
  const mayChange = mayWork(useQuery(sessionQuery).data?.session?.role)
  const one = useQuery({
    queryKey: [...DASHBOARDS, 'text', id],
    queryFn: ({ signal }) => call(() => dashboards.getDashboard({ id }, { signal, timeoutMs: 10_000 }), [Status.NotFound]),
    enabled: mayChange,
    // What is changed must be what there is, and it is not asked for again meanwhile.
    staleTime: Infinity,
    gcTime: 0,
  })
  const d = one.data?.dashboard

  return (
    <Stack gap="lg">
      <Breadcrumbs>
        <TextLink to="/dashboards" size="sm">Dashboards</TextLink>
        <TextLink to="/dashboards/$id" params={{ id }} size="sm">Details</TextLink>
        <Text size="sm" c="dimmed">Change</Text>
      </Breadcrumbs>
      {!mayChange ? (
        <Alert color="gray" title="Your role does not allow this">An analyst or an administrator can change dashboards.</Alert>
      ) : one.isPending ? (
        <Group gap="xs"><Loader size="xs" /><Text>Loading the dashboard…</Text></Group>
      ) : one.isError ? (
        <Alert color="red" title="The dashboard could not be loaded">{one.error.message}</Alert>
      ) : d === undefined ? (
        <Alert color="gray" title="No such dashboard">It may have been removed since.</Alert>
      ) : d.builtIn ? (
        <Alert color="gray" title="This one comes with Wardeon">It stays as it is. Add another from it, and change that.</Alert>
      ) : (
        <>
          <Title order={1} style={{ wordBreak: 'break-word' }}>{d.name}</Title>
          <DashboardForm key={id} before={d} start={{ name: d.name, about: d.description, panels: d.panels }} />
        </>
      )}
    </Stack>
  )
}
