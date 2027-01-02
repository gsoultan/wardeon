// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// Where to look first: the hosts and accounts that the alerts of the last
// seven days weigh the most on.

import { Code as Status } from '@connectrpc/connect'
import { Alert, Button, Group, Loader, SegmentedControl, Stack, Table, Text, TextInput, Title } from '@mantine/core'
import { useInfiniteQuery, useIsFetching } from '@tanstack/react-query'
import { useNavigate, useSearch } from '@tanstack/react-router'
import { Severity } from '../components/Severity'
import { TextLink } from '../components/TextLink'
import type { Risk as Found } from '../gen/wardeon/v1/risk_pb'
import { ago, count, time } from '../lib/format'
import { call, risk } from '../lib/hub'
import { MAX_FILTER } from '../lib/inventory'
import { KINDS, RISK, unlisted, type Of } from '../lib/risk'
import { useTyped } from '../lib/useTyped'

const LIMIT = 100
/** At most this many pages are held and drawn. */
const MAX_PAGES = 20

const SHOW = Object.entries(KINDS).map(([value, { label }]) => ({ value, label }))

export default function Risk() {
  const { of = 'hosts', q = '' } = useSearch({ from: '/risk' })
  const navigate = useNavigate()
  const go = (to: Of, text: string) => void navigate({ to: '/risk', search: { ...(to === 'accounts' && { of: to }), ...(text !== '' && { q: text }) }, replace: true, resetScroll: false })
  const [typed, type] = useTyped(q, (text) => go(of, text))
  const busy = useIsFetching({ queryKey: RISK }) > 0

  return (
    <Stack gap="lg">
      <Group justify="space-between">
        <Title order={1}>Risk</Title>
        <Group gap="xs">
          {busy && <Loader size="xs" aria-label="Refreshing" />}
          <SegmentedControl aria-label="What to list" size="xs" value={of} onChange={(v) => go(v as Of, typed.trim())} data={SHOW} />
        </Group>
      </Group>
      <TextInput
        label="Filter"
        placeholder="Part of a name"
        maxLength={MAX_FILTER}
        value={typed}
        onChange={(e) => type(e.currentTarget.value)}
      />
      <List of={of} filter={q} />
    </Stack>
  )
}

function List({ of, filter }: { of: Of; filter: string }) {
  const { kind, one } = KINDS[of]
  const list = useInfiniteQuery({
    queryKey: [...RISK, 'list', of, filter],
    queryFn: ({ signal, pageParam }) => call(() => risk.listRisks({ kind, filter, limit: LIMIT, offset: pageParam }, { signal, timeoutMs: 10_000 }), [Status.InvalidArgument]),
    initialPageParam: 0,
    getNextPageParam: (last, pages) => {
      const held = pages.reduce((n, p) => n + p.risks.length, 0)
      return held >= last.total || last.risks.length === 0 || pages.length >= MAX_PAGES ? undefined : held
    },
    // Not while someone reads further pages: each would be asked for again.
    refetchInterval: (q) => ((q.state.data?.pages.length ?? 0) > 1 ? false : 60_000),
    // Hosts are not shown as accounts while those load.
    placeholderData: (before, query) => (query?.queryKey[2] === of ? before : undefined),
  })
  const last = list.data?.pages.at(-1)

  if (list.isPending) return <Group gap="xs"><Loader size="xs" /><Text>Loading {one}s…</Text></Group>
  if (list.isError) return <Alert color="red" title={`The ${one}s could not be loaded`}>{list.error.message}</Alert>
  return (
    <>
      {last?.partial && <Alert color="yellow" title="Not every alert was looked at">The hub stopped after a few seconds, so a score may be too low, or missing. The latest alerts are counted first.</Alert>}
      {last === undefined || last.total === 0 ? (
        filter !== '' ? (
          <Alert color="gray" title={`No ${one}s match`}>None that the hub knows with this in the name has an open alert of the last seven days. Try part of a name, or clear the filter.</Alert>
        ) : (
          <Alert color="gray" title={`No ${one}s with a score`}>No {one} that the hub knows has an open alert of the last seven days.</Alert>
        )
      ) : (
        <>
          <Text size="sm" c="dimmed">{count(last.total, one)}, the highest score first. A score goes from 1 to 100 and comes from the open alerts of the last seven days: the more severe and the more recent, the more each adds.</Text>
          <RiskTable of={of} all={list.data.pages.flatMap((p) => p.risks)} />
          {list.hasNextPage && (
            <Group>
              <Button variant="default" loading={list.isFetchingNextPage} onClick={() => void list.fetchNextPage()}>Show more {one}s</Button>
            </Group>
          )}
        </>
      )}
    </>
  )
}

function RiskTable({ of, all }: { of: Of; all: readonly Found[] }) {
  return (
    <Table.ScrollContainer minWidth={760}>
      <Table highlightOnHover>
        <Table.Thead>
          <Table.Tr>
            <Table.Th>Score</Table.Th>
            <Table.Th>Level</Table.Th>
            <Table.Th w="28%">{of === 'hosts' ? 'Host' : 'Account'}</Table.Th>
            <Table.Th w="36%">Why</Table.Th>
            <Table.Th>Open alerts</Table.Th>
            <Table.Th>Latest</Table.Th>
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {all.map((r) => (
            <Table.Tr key={r.name}>
              <Table.Td><Text size="sm">{r.score}</Text></Table.Td>
              <Table.Td><Severity level={r.level} /></Table.Td>
              <Table.Td><TextLink to="/risk/$of/$name" params={{ of, name: r.name }} fw={500} style={{ wordBreak: 'break-all' }}>{r.name}</TextLink></Table.Td>
              <Table.Td>
                {r.reasons.map((w) => <Text key={w.ruleId} size="sm" style={{ wordBreak: 'break-word' }}>{w.title}</Text>)}
                {r.moreReasons > 0 && <Text size="sm" c="dimmed">{unlisted(r)}</Text>}
              </Table.Td>
              <Table.Td><Text size="sm">{r.alerts.toLocaleString()}</Text></Table.Td>
              <Table.Td><Text size="sm" title={time(r.lastUnixNanos)}>{ago(r.lastUnixNanos)}</Text></Table.Td>
            </Table.Tr>
          ))}
        </Table.Tbody>
      </Table>
    </Table.ScrollContainer>
  )
}
