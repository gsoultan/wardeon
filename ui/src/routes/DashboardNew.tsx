// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// A new dashboard, empty or as a copy of another.

import { Code as Status } from '@connectrpc/connect'
import { Alert, Breadcrumbs, Group, Loader, Stack, Text, Title } from '@mantine/core'
import { useQuery } from '@tanstack/react-query'
import { useSearch } from '@tanstack/react-router'
import { DashboardForm } from '../components/DashboardForm'
import { TextLink } from '../components/TextLink'
import { copyName, DASHBOARDS } from '../lib/dashboards'
import { call, dashboards } from '../lib/hub'
import { mayWork } from '../lib/work'
import { sessionQuery } from '../queryClient'

export default function DashboardNew() {
  const { from = '' } = useSearch({ from: '/dashboards/new' })
  const mayChange = mayWork(useQuery(sessionQuery).data?.session?.role)
  const model = useQuery({
    queryKey: [...DASHBOARDS, 'text', from],
    queryFn: ({ signal }) => call(() => dashboards.getDashboard({ id: from }, { signal, timeoutMs: 10_000 }), [Status.NotFound]),
    enabled: from !== '' && mayChange,
    staleTime: Infinity,
    gcTime: 0,
  })
  const d = model.data?.dashboard

  return (
    <Stack gap="lg">
      <Breadcrumbs>
        <TextLink to="/dashboards" size="sm">Dashboards</TextLink>
        <Text size="sm" c="dimmed">New</Text>
      </Breadcrumbs>
      <Title order={1}>Add a dashboard</Title>
      {!mayChange ? (
        <Alert color="gray" title="Your role does not allow this">An analyst or an administrator can add dashboards.</Alert>
      ) : from === '' ? (
        <DashboardForm key="blank" before={undefined} start={BLANK} />
      ) : model.isPending ? (
        <Group gap="xs"><Loader size="xs" /><Text>Loading the dashboard…</Text></Group>
      ) : model.isError ? (
        <Alert color="red" title="The dashboard could not be loaded">{model.error.message}</Alert>
      ) : d === undefined ? (
        <Alert color="gray" title="No such dashboard">It may have been removed since.</Alert>
      ) : (
        <DashboardForm key={from} before={undefined} start={{ name: copyName(d.name), about: d.description, panels: d.panels }} />
      )}
    </Stack>
  )
}

const BLANK = { name: '', about: '', panels: [] }
