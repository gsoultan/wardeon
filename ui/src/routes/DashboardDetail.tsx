// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// One dashboard. Its panels are counted when it is opened and when somebody
// asks again, never by themselves: twenty counts are work for a small hub.

import { Code as Status } from '@connectrpc/connect'
import { Alert, Breadcrumbs, Button, Grid, Group, Loader, Modal, Stack, Text, Title } from '@mantine/core'
import { notifications } from '@mantine/notifications'
import { IconCopy, IconPencil, IconRefresh, IconTrash } from '@tabler/icons-react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useNavigate, useParams } from '@tanstack/react-router'
import { useState } from 'react'
import { PanelView } from '../components/PanelView'
import { TextLink } from '../components/TextLink'
import { Look, type Dashboard, type Panel } from '../gen/wardeon/v1/dashboard_pb'
import { afresh, DASHBOARDS } from '../lib/dashboards'
import { ago, time } from '../lib/format'
import { call, dashboards } from '../lib/hub'
import { mayWork } from '../lib/work'
import { sessionQuery } from '../queryClient'

export default function DashboardDetail() {
  const { id } = useParams({ from: '/dashboards/$id' })
  const one = useQuery({
    queryKey: [...DASHBOARDS, 'one', id],
    queryFn: ({ signal }) => call(() => dashboards.getDashboard({ id }, { signal, timeoutMs: 10_000 }), [Status.NotFound]),
  })

  return (
    <Stack gap="lg">
      <Breadcrumbs>
        <TextLink to="/dashboards" size="sm">Dashboards</TextLink>
        <Text size="sm" c="dimmed">Details</Text>
      </Breadcrumbs>
      {one.isPending ? (
        <Group gap="xs"><Loader size="xs" /><Text>Loading the dashboard…</Text></Group>
      ) : one.isError ? (
        <Alert color="red" title="The dashboard could not be loaded">{one.error.message}</Alert>
      ) : one.data.dashboard === undefined ? (
        <Alert color="gray" title="No such dashboard">It may have been removed since.</Alert>
      ) : (
        <Details key={id} dashboard={one.data.dashboard} />
      )}
    </Stack>
  )
}

/** How much of the page a panel takes. */
function wide(p: Panel) {
  if (p.wide) return 12
  return p.look === Look.NUMBER ? { base: 6, lg: 3 } : { base: 12, md: 6 }
}

function Details({ dashboard: d }: { dashboard: Dashboard }) {
  return (
    <>
      <Stack gap="xs">
        <Title order={1} style={{ wordBreak: 'break-word' }}>{d.name}</Title>
        {d.description !== '' && <Text style={{ whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>{d.description}</Text>}
        {!d.builtIn && <Text size="sm" c="dimmed" title={time(d.changedUnixNanos)}>Changed by {d.changedBy}, {ago(d.changedUnixNanos)}</Text>}
        <Work dashboard={d} />
      </Stack>
      <Grid>
        {d.panels.map((p, i) => <Grid.Col key={i} span={wide(p)}><PanelView panel={p} /></Grid.Col>)}
      </Grid>
    </>
  )
}

/** What can be done about the dashboard. */
function Work({ dashboard: d }: { dashboard: Dashboard }) {
  const client = useQueryClient()
  const navigate = useNavigate()
  const [isRemoving, setRemoving] = useState(false)
  const mayChange = mayWork(useQuery(sessionQuery).data?.session?.role)
  const remove = useMutation({
    mutationFn: () => call(() => dashboards.removeDashboard({ id: d.id }, { timeoutMs: 10_000 }), [Status.InvalidArgument]),
    onSuccess: async () => {
      notifications.show({ title: 'The dashboard is removed', message: 'The events and alerts it counted stay.' })
      setRemoving(false)
      await navigate({ to: '/dashboards' })
      await client.invalidateQueries({ queryKey: [...DASHBOARDS, 'list'] })
    },
  })
  const stop = () => {
    setRemoving(false)
    remove.reset()
  }

  return (
    <>
      <Group gap="xs">
        {mayChange && !d.builtIn && <Button leftSection={<IconPencil size={16} aria-hidden />} onClick={() => void navigate({ to: '/dashboards/$id/change', params: { id: d.id } })}>Change</Button>}
        <Button variant="default" leftSection={<IconRefresh size={16} aria-hidden />} onClick={() => void afresh(client)}>Count again</Button>
        {mayChange && <Button variant="default" leftSection={<IconCopy size={16} aria-hidden />} onClick={() => void navigate({ to: '/dashboards/new', search: { from: d.id } })}>Add another from it</Button>}
        {mayChange && !d.builtIn && <Button variant="default" leftSection={<IconTrash size={16} aria-hidden />} onClick={() => setRemoving(true)}>Remove</Button>}
      </Group>
      <Modal opened={isRemoving} onClose={stop} title="Remove a dashboard" size="lg">
        <Stack gap="md">
          <Text fw={600} style={{ wordBreak: 'break-word' }}>{d.name}</Text>
          <Text>It is gone for everybody. The events and alerts it counted stay.</Text>
          {remove.isError && <Alert color="red" title="The dashboard is not removed" role="alert">{remove.error.message}</Alert>}
          <Group justify="flex-end">
            <Button variant="default" onClick={stop}>Cancel</Button>
            <Button color="red" loading={remove.isPending} onClick={() => remove.mutate()}>Remove the dashboard</Button>
          </Group>
        </Stack>
      </Modal>
    </>
  )
}
