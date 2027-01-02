// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// What is on all hosts together: which there are, and where a package, a port,
// a process, an account or a container is.

import { Code as Status } from '@connectrpc/connect'
import { Alert, Badge, Button, Group, Loader, SegmentedControl, Stack, Table, Text, TextInput, Title } from '@mantine/core'
import { useInfiniteQuery, useIsFetching } from '@tanstack/react-query'
import { useNavigate, useSearch } from '@tanstack/react-router'
import { INVENTORY, InventoryList } from '../components/InventoryList'
import { TextLink } from '../components/TextLink'
import { AgentState } from '../gen/wardeon/v1/access_pb'
import type { Host } from '../gen/wardeon/v1/inventory_pb'
import { STATE } from '../lib/agents'
import { ago, count, time } from '../lib/format'
import { call, inventory } from '../lib/hub'
import { choice, LIST_NAMES, LISTS, machine, MAX_FILTER, size, type Show } from '../lib/inventory'
import { useTyped } from '../lib/useTyped'

const LIMIT = 100
/** At most this many pages are held and drawn. */
const MAX_PAGES = 20

const SHOW: { value: Show; label: string }[] = [
  { value: 'hosts', label: 'Hosts' },
  ...LIST_NAMES.map((value) => ({ value, label: LISTS[value].label })),
]

export default function Inventory() {
  const { show = 'hosts', q = '' } = useSearch({ from: '/inventory' })
  const navigate = useNavigate()
  const go = (to: Show, filter: string) => void navigate({ to: '/inventory', search: choice({ show: to, q: filter }), replace: true, resetScroll: false })
  const [typed, type] = useTyped(q, (text) => go(show, text))
  const busy = useIsFetching({ queryKey: INVENTORY }) > 0

  return (
    <Stack gap="lg">
      <Group justify="space-between">
        <Title order={1}>Inventory</Title>
        <Group gap="xs" maw="100%">
          {busy && <Loader size="xs" aria-label="Refreshing" />}
          <SegmentedControl aria-label="What to list" size="xs" maw="100%" style={{ overflowX: 'auto' }} value={show} onChange={(v) => go(v as Show, typed)} data={SHOW} />
        </Group>
      </Group>
      <TextInput
        label="Filter"
        placeholder={show === 'hosts' ? 'Part of a name or a system, such as Debian' : `${LISTS[show].placeholder}, or a host`}
        maxLength={MAX_FILTER}
        value={typed}
        onChange={(e) => type(e.currentTarget.value)}
      />
      {show === 'hosts' ? <Hosts filter={q} /> : <InventoryList key={show} list={show} filter={q} none="What agents find on their hosts appears here within two minutes of their start.">Select a host to see all that is on it.</InventoryList>}
    </Stack>
  )
}

function Hosts({ filter }: { filter: string }) {
  const hosts = useInfiniteQuery({
    queryKey: [...INVENTORY, 'hosts', filter],
    queryFn: ({ signal, pageParam }) => call(() => inventory.listHosts({ limit: LIMIT, offset: pageParam, filter }, { signal, timeoutMs: 10_000 }), [Status.InvalidArgument]),
    initialPageParam: 0,
    getNextPageParam: (last, pages) => {
      const held = pages.reduce((n, p) => n + p.hosts.length, 0)
      return held >= last.total || last.hosts.length === 0 || pages.length >= MAX_PAGES ? undefined : held
    },
    // Not while someone reads further pages: each would be asked for again.
    refetchInterval: (q) => ((q.state.data?.pages.length ?? 0) > 1 ? false : 60_000),
    placeholderData: (before) => before,
  })
  const total = hosts.data?.pages.at(-1)?.total ?? 0

  if (hosts.isPending) return <Group gap="xs"><Loader size="xs" /><Text>Loading hosts…</Text></Group>
  if (hosts.isError) return <Alert color="red" title="The hosts could not be loaded">{hosts.error.message}</Alert>
  if (total === 0) {
    return filter !== '' ? (
      <Alert color="gray" title="No hosts match">Try part of a name, or clear the filter.</Alert>
    ) : (
      <Alert color="gray" title="No hosts yet">An agent tells what is on its host within two minutes of its start, unless WARDEON_AGENT_INVENTORY is off there. One of an older version does not.</Alert>
    )
  }
  return (
    <>
      <Text size="sm" c="dimmed">{count(total, 'host')}. Select one to see what is installed, listens and runs there, and who can sign in.</Text>
      <HostTable hosts={hosts.data.pages.flatMap((p) => p.hosts)} />
      {hosts.hasNextPage && (
        <Group>
          <Button variant="default" loading={hosts.isFetchingNextPage} onClick={() => void hosts.fetchNextPage()}>Show more hosts</Button>
        </Group>
      )}
    </>
  )
}

function HostTable({ hosts }: { hosts: readonly Host[] }) {
  return (
    <Table.ScrollContainer minWidth={760}>
      <Table highlightOnHover>
        <Table.Thead>
          <Table.Tr>
            <Table.Th>State</Table.Th>
            <Table.Th w="30%">Host</Table.Th>
            <Table.Th>System</Table.Th>
            <Table.Th>Machine</Table.Th>
            <Table.Th>Started</Table.Th>
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {hosts.map(({ name, state, system: s }) => (
            <Table.Tr key={name}>
              <Table.Td><Badge variant="light" miw="max-content" color={STATE[state].color}>{STATE[state].label}</Badge></Table.Td>
              <Table.Td>
                <TextLink to="/inventory/$host" params={{ host: name }} fw={500} style={{ wordBreak: 'break-all' }}>{name}</TextLink>
                {state === AgentState.SILENT && <Text size="sm" c="red">Its agent is silent, so what is listed may be old.</Text>}
              </Table.Td>
              <Table.Td>
                <Text size="sm">{s === undefined || s.os === '' ? '—' : s.os}</Text>
                {s && s.kernel !== '' && <Text size="sm" ff="monospace" c="dimmed" style={{ wordBreak: 'break-word' }}>{s.kernel}</Text>}
              </Table.Td>
              <Table.Td>
                <Text size="sm">{s === undefined || size(s) === '' ? '—' : size(s)}</Text>
                {s && <Text size="sm" c="dimmed" style={{ wordBreak: 'break-word' }}>{machine(s)}</Text>}
              </Table.Td>
              <Table.Td>{s === undefined || s.startedUnixNanos === 0n ? <Text size="sm" c="dimmed">—</Text> : <Text size="sm" title={time(s.startedUnixNanos)}>{ago(s.startedUnixNanos)}</Text>}</Table.Td>
            </Table.Tr>
          ))}
        </Table.Tbody>
      </Table>
    </Table.ScrollContainer>
  )
}
