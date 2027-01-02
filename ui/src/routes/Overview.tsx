// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { Alert, Card, Group, Loader, SimpleGrid, Stack, Text, Title } from '@mantine/core'
import { useQuery } from '@tanstack/react-query'
import { AlertTable } from '../components/AlertTable'
import { TextLink } from '../components/TextLink'
import type { CountryStatus } from '../gen/wardeon/v1/hub_pb'
import { edition } from '../lib/countries'
import { bytes, count, sentence, since } from '../lib/format'
import { call, detection } from '../lib/hub'
import { statusQuery } from '../queryClient'
import { useUi } from '../store/ui'

/** How many of the latest alerts are shown here. */
const LATEST = 5

export default function Overview() {
  // One call answers health, version and size; polled slowly, and only
  // while the tab is visible (TanStack Query's default), to keep the hub idle.
  const status = useQuery({
    ...statusQuery,
    refetchInterval: 30_000,
  })
  const hubIs = status.data

  return (
    <Stack gap="lg">
      <Title order={1}>Overview</Title>
      {hubIs && hubIs.problem !== '' && (
        <Alert color="red" title="The hub is not storing events">{hubIs.problem}. Agents keep what they could not send and send it again.</Alert>
      )}
      <SimpleGrid cols={{ base: 1, sm: 2, lg: 4 }}>
        <Card withBorder>
          <Text size="sm" c="dimmed">Hub</Text>
          {status.isPending ? (
            <Group gap="xs" mt="xs"><Loader size="xs" /><Text>Checking…</Text></Group>
          ) : status.isError ? (
            <Alert color="red" mt="xs" title="Hub not reachable">{status.error.message}</Alert>
          ) : (
            <>
              <Text fw={600} size="xl" mt="xs">{status.data.healthy ? 'Healthy' : 'Not healthy'}</Text>
              <Text size="sm" c="dimmed">Version {status.data.version}, {count(status.data.workers, 'worker')}</Text>
            </>
          )}
        </Card>
        <Card withBorder>
          <Text size="sm" c="dimmed">Active alerts</Text>
          <Text fw={600} size="xl" mt="xs">
            {hubIs ? <TextLink to="/alerts" inherit>{hubIs.alertsOpen.toLocaleString()}</TextLink> : '—'}
          </Text>
          <Text size="sm" c="dimmed">Something was added in the last 10 minutes</Text>
        </Card>
        <Card withBorder>
          <Text size="sm" c="dimmed">Events stored</Text>
          <Text fw={600} size="xl" mt="xs">{hubIs ? hubIs.eventsStored.toLocaleString() : '—'}</Text>
          {hubIs && (
            <Text size="sm" c="dimmed">
              {hubIs.storedBytes > 0n ? `${bytes(hubIs.storedBytes)} of ` : 'Up to '}
              {bytes(hubIs.storedCapacityBytes)} on disk, kept {count(hubIs.keepDays, 'day')} at most
            </Text>
          )}
          {hubIs && hubIs.batchesRefused > 0n && (
            <Text size="sm" c="red" mt={4}>{count(hubIs.batchesRefused, 'batch', 'batches')} refused as malformed</Text>
          )}
        </Card>
        <Card withBorder>
          <Text size="sm" c="dimmed">Rules running</Text>
          <Text fw={600} size="xl" mt="xs">
            {hubIs ? <TextLink to="/rules" inherit>{hubIs.rulesRunning.toLocaleString()}</TextLink> : '—'}
          </Text>
          {hubIs && hubIs.rulesFailed > 0 ? (
            <Text size="sm" c="red">{hubIs.rulesFailed.toLocaleString()} cannot run; the rules page says why</Text>
          ) : (
            <Text size="sm" c="dimmed">On every event as it arrives</Text>
          )}
          {hubIs && hubIs.matchesDropped > 0n && (
            <Text size="sm" c="red" mt={4}>{count(hubIs.matchesDropped, 'match', 'matches')} dropped in a flood</Text>
          )}
        </Card>
      </SimpleGrid>
      <Latest />
      {hubIs?.countries?.isOn && <Countries of={hubIs.countries} />}
    </Stack>
  )
}

/** From when the list of countries is, and what is wrong with it. */
function Countries({ of }: { of: CountryStatus }) {
  return (
    <Text size="sm" c="dimmed" style={{ wordBreak: 'break-word' }}>
      {of.ranges === 0
        ? of.problem === '' ? 'Events do not say yet in which country an address is: the hub is about to get the list.' : 'Events do not say in which country an address is.'
        : `Which country an address is in is from a list ${of.month === 0 ? 'the hub got in' : 'of'} ${edition(of)}.`}
      {of.problem !== '' && ` ${of.ranges === 0 ? 'The hub has no list.' : 'The hub has no newer list.'} ${sentence(of.problem)}`}
    </Text>
  )
}

function Latest() {
  const range = useUi((s) => s.timeRange)
  const latest = useQuery({
    queryKey: ['detection', 'latest', range],
    queryFn: ({ signal }) => call(() => detection.listAlerts({ limit: LATEST, afterUnixNanos: since(range) }, { signal, timeoutMs: 10_000 })),
    refetchInterval: 30_000,
    select: (r) => r.alerts,
  })

  return (
    <Stack gap="xs">
      <Title order={2} size="h4">Latest alerts</Title>
      {latest.isPending ? (
        <Group gap="xs"><Loader size="xs" /><Text>Loading alerts…</Text></Group>
      ) : latest.isError ? (
        <Alert color="red" title="Alerts could not be loaded">{latest.error.message}</Alert>
      ) : latest.data.length === 0 ? (
        <Alert color="gray" title="No alerts in this time range">
          Every event is checked against the rules as it arrives, and what they find appears here.
        </Alert>
      ) : (
        <AlertTable alerts={latest.data} />
      )}
    </Stack>
  )
}
