// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// One host or account: its score, and what of it comes from which rule.

import { Code as Status } from '@connectrpc/connect'
import { Alert, Breadcrumbs, Group, Loader, Stack, Table, Text, Title } from '@mantine/core'
import { useQuery } from '@tanstack/react-query'
import { useParams } from '@tanstack/react-router'
import { Severity } from '../components/Severity'
import { TextLink } from '../components/TextLink'
import type { Risk, RiskReason } from '../gen/wardeon/v1/risk_pb'
import { ago, count, time } from '../lib/format'
import { call, risk } from '../lib/hub'
import { adds, eventsOf, kindOf, KINDS, RISK, type Of } from '../lib/risk'

export default function RiskDetail() {
  const { of: text, name } = useParams({ from: '/risk/$of/$name' })
  const of = kindOf(text)

  return (
    <Stack gap="lg">
      <Breadcrumbs>
        <TextLink to="/risk" search={of === 'accounts' ? { of } : {}} size="sm">Risk</TextLink>
        <Text size="sm" c="dimmed">Details</Text>
      </Breadcrumbs>
      {of === undefined ? <Alert color="gray" title="No such page">There is a score for each host and for each account.</Alert> : <One of={of} name={name} />}
    </Stack>
  )
}

function One({ of, name }: { of: Of; name: string }) {
  const { kind, one } = KINDS[of]
  const found = useQuery({
    queryKey: [...RISK, 'one', of, name],
    queryFn: ({ signal }) => call(() => risk.getRisk({ kind, name }, { signal, timeoutMs: 10_000 }), [Status.InvalidArgument]),
    refetchInterval: 60_000,
  })

  if (found.isPending) return <Group gap="xs"><Loader size="xs" /><Text>Loading the {one}…</Text></Group>
  if (found.isError) return <Alert color="red" title={`The ${one} could not be loaded`}>{found.error.message}</Alert>
  const partial = found.data.partial && <Alert color="yellow" title="Not every alert was looked at">The hub stopped after a few seconds, so the score may be too low, or missing. The latest alerts are counted first.</Alert>
  return (
    <>
      {found.data.risk === undefined ? (
        <>
          {partial}
          <Alert color="gray" title="Nothing adds to its score">No open alert of the last seven days is about {of === 'hosts' ? 'a host' : 'an account that the hub knows'} of this name.</Alert>
        </>
      ) : (
        <>
          <Head of={of} r={found.data.risk} />
          {partial}
          <Stack gap="xs">
            <Title order={2} size="h4">What adds to it</Title>
            <Text size="sm" c="dimmed">An alert counts in full on its first day, and then less each day until it is a week old. Of several alerts of one rule, each adds half of the one before. One that is closed adds nothing. A score stops at 100, however much they add up to.</Text>
            {found.data.risk.moreReasons > 0 && <Text size="sm" c="dimmed">The first {found.data.risk.reasons.length} of {count(found.data.risk.reasons.length + found.data.risk.moreReasons, 'rule')}.</Text>}
            <Reasons all={found.data.risk.reasons} />
          </Stack>
        </>
      )}
    </>
  )
}

function Head({ of, r }: { of: Of; r: Risk }) {
  return (
    <Stack gap="xs">
      <Group gap="xs">
        <Severity level={r.level} />
        <Text size="sm" c="dimmed">{r.score} of 100, from {count(r.alerts, 'open alert')}, <Text span inherit title={time(r.lastUnixNanos)}>the latest {ago(r.lastUnixNanos)}</Text></Text>
      </Group>
      <Title order={1} style={{ wordBreak: 'break-all' }}>{r.name}</Title>
      <Group gap="xs">
        {of === 'hosts' && <TextLink to="/inventory/$host" params={{ host: r.name }} size="sm">What is on it</TextLink>}
        <TextLink to="/search" search={{ q: eventsOf(of, r.name) }} size="sm">Its events</TextLink>
      </Group>
    </Stack>
  )
}

function Reasons({ all }: { all: readonly RiskReason[] }) {
  return (
    <Table.ScrollContainer minWidth={760}>
      <Table highlightOnHover>
        <Table.Thead>
          <Table.Tr>
            <Table.Th>Severity</Table.Th>
            <Table.Th w="45%">Rule</Table.Th>
            <Table.Th>Adds</Table.Th>
            <Table.Th>Latest alert</Table.Th>
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {all.map((r) => (
            <Table.Tr key={r.ruleId}>
              <Table.Td><Severity level={r.severity} /></Table.Td>
              <Table.Td><TextLink to="/rules/$id" params={{ id: r.ruleId }} fw={500} style={{ wordBreak: 'break-word' }}>{r.title}</TextLink></Table.Td>
              <Table.Td><Text size="sm">{adds(r)}</Text></Table.Td>
              <Table.Td><TextLink to="/alerts/$id" params={{ id: String(r.lastAlertId) }} size="sm" title={time(r.lastUnixNanos)}>{ago(r.lastUnixNanos)}</TextLink></Table.Td>
            </Table.Tr>
          ))}
        </Table.Tbody>
      </Table>
    </Table.ScrollContainer>
  )
}
