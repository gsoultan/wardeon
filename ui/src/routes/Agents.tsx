// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// Every host and gateway that may send events, those that stopped first.

import { ActionIcon, Alert, Badge, Button, Group, Loader, Menu, Stack, Table, Text, TextInput, Title } from '@mantine/core'
import { useDebouncedValue } from '@mantine/hooks'
import { IconDotsVertical, IconKey, IconPlus, IconTrash } from '@tabler/icons-react'
import { useInfiniteQuery, useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { AgentDialog, type Task } from '../components/AgentDialog'
import { TextLink } from '../components/TextLink'
import { AgentState, Role, type Agent } from '../gen/wardeon/v1/access_pb'
import { MAX_NAME } from '../lib/agents'
import { ago, count, searchFor, time } from '../lib/format'
import { agents, call } from '../lib/hub'
import { sessionQuery } from '../queryClient'

const LIMIT = 100
/** At most this many pages are held and drawn. */
const MAX_PAGES = 20

const STATE: Record<AgentState, { label: string; color: string }> = {
  [AgentState.UNSPECIFIED]: { label: 'unknown', color: 'gray' },
  [AgentState.NOT_SEEN]: { label: 'not seen', color: 'gray' },
  [AgentState.REPORTING]: { label: 'reporting', color: 'teal' },
  [AgentState.SILENT]: { label: 'silent', color: 'red' },
  [AgentState.QUIET]: { label: 'quiet', color: 'gray' },
}

export default function Agents() {
  const [typed, setTyped] = useState('')
  const [filter] = useDebouncedValue(typed.trim(), 250)
  const [task, setTask] = useState<Task | null>(null)
  const mayChange = useQuery(sessionQuery).data?.session?.role === Role.ADMIN
  const list = useInfiniteQuery({
    queryKey: ['access', 'agents', filter],
    queryFn: ({ signal, pageParam }) => call(() => agents.listAgents({ limit: LIMIT, offset: pageParam, filter }, { signal, timeoutMs: 10_000 })),
    initialPageParam: 0,
    getNextPageParam: (last, pages) => {
      const held = pages.reduce((n, p) => n + p.agents.length, 0)
      return held >= last.total || last.agents.length === 0 || pages.length >= MAX_PAGES ? undefined : held
    },
    // Not while someone reads further pages: each would be asked for again.
    refetchInterval: (q) => ((q.state.data?.pages.length ?? 0) > 1 ? false : 30_000),
    placeholderData: (before) => before,
  })
  const last = list.data?.pages.at(-1)

  return (
    <Stack gap="lg">
      <Group justify="space-between">
        <Title order={1}>Agents</Title>
        <Group gap="xs">
          {list.isFetching && <Loader size="xs" aria-label="Refreshing" />}
          {mayChange && <Button leftSection={<IconPlus size={16} aria-hidden />} onClick={() => setTask({ do: 'add' })}>Add an agent</Button>}
        </Group>
      </Group>
      {last !== undefined && last.unknownCalls > 0n && (
        <Alert color="yellow" title="Something calls with a key the hub does not know">
          {count(last.unknownCalls, 'time')} since the hub started, last from {last.unknownAddress === '' ? 'an unknown address' : last.unknownAddress}. If an agent runs there, give it its key; if not, somebody is trying to send events.
        </Alert>
      )}
      <TextInput label="Filter" placeholder="Part of a name" maxLength={MAX_NAME} value={typed} onChange={(e) => setTyped(e.currentTarget.value)} />
      {list.isPending ? (
        <Group gap="xs"><Loader size="xs" /><Text>Loading agents…</Text></Group>
      ) : list.isError ? (
        <Alert color="red" title="Agents could not be loaded">{list.error.message}</Alert>
      ) : last === undefined || last.total === 0 ? (
        filter === '' ? (
          <Alert color="gray" title="No agents yet">
            {mayChange ? 'Add one for each host you want to watch, each Gateon gateway, and each program that sends its own events. Each gets a key of its own.' : 'An administrator can add one for each host, gateway and program to watch.'}
          </Alert>
        ) : (
          <Alert color="gray" title="No agents match">Try part of a name, or clear the filter.</Alert>
        )
      ) : (
        <>
          <Text size="sm" c="dimmed">{count(last.total, 'agent')}. A Wardeon agent calls every minute, even with nothing to send, and one that has not for 3 minutes raises an alert. Events are counted from when the hub started.</Text>
          <AgentTable agents={list.data.pages.flatMap((p) => p.agents)} act={mayChange ? setTask : undefined} />
          {list.hasNextPage && (
            <Group>
              <Button variant="default" loading={list.isFetchingNextPage} onClick={() => void list.fetchNextPage()}>Show more agents</Button>
            </Group>
          )}
        </>
      )}
      <AgentDialog task={task} close={() => setTask(null)} />
    </Stack>
  )
}

function AgentTable({ agents: rows, act }: { agents: readonly Agent[]; act: ((t: Task) => void) | undefined }) {
  return (
    <Table.ScrollContainer minWidth={760}>
      <Table highlightOnHover>
        <Table.Thead>
          <Table.Tr>
            <Table.Th>State</Table.Th>
            <Table.Th w="40%">Agent</Table.Th>
            <Table.Th>Last called</Table.Th>
            <Table.Th>Events sent</Table.Th>
            <Table.Th>Program</Table.Th>
            {act && <Table.Th w={40} aria-label="Actions" />}
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {rows.map((a) => (
            <Table.Tr key={a.name}>
              <Table.Td><Badge variant="light" miw="max-content" color={STATE[a.state].color}>{STATE[a.state].label}</Badge></Table.Td>
              <Table.Td>
                <TextLink to="/search" search={{ q: searchFor('agent.name', a.name) }} fw={500} style={{ wordBreak: 'break-all' }}>{a.name}</TextLink>
                {a.state === AgentState.SILENT && <Text size="sm" c="red">It is stopped, or cut off from the hub. Nothing on this host is watched.</Text>}
                {a.state === AgentState.QUIET && <Text size="sm" c="dimmed">It calls only when it has something to send.</Text>}
              </Table.Td>
              <Table.Td>
                {a.lastSeenUnixNanos === 0n ? <Text size="sm" c="dimmed">{a.state === AgentState.SILENT ? 'not since the hub started' : 'not yet'}</Text> : <Text size="sm" title={time(a.lastSeenUnixNanos)}>{ago(a.lastSeenUnixNanos)}</Text>}
              </Table.Td>
              <Table.Td><Text size="sm">{a.events.toLocaleString()}</Text></Table.Td>
              <Table.Td><Text size="sm" ff="monospace" style={{ wordBreak: 'break-all' }}>{a.client === '' ? '—' : a.client}</Text></Table.Td>
              {act && (
                <Table.Td>
                  <Menu position="bottom-end">
                    <Menu.Target>
                      <ActionIcon variant="subtle" color="gray" aria-label={`Actions for ${a.name}`}><IconDotsVertical size={16} aria-hidden /></ActionIcon>
                    </Menu.Target>
                    <Menu.Dropdown>
                      <Menu.Item leftSection={<IconKey size={16} aria-hidden />} onClick={() => act({ do: 'replace', name: a.name })}>Replace the key</Menu.Item>
                      <Menu.Item color="red" leftSection={<IconTrash size={16} aria-hidden />} onClick={() => act({ do: 'remove', name: a.name })}>Remove</Menu.Item>
                    </Menu.Dropdown>
                  </Menu>
                </Table.Td>
              )}
            </Table.Tr>
          ))}
        </Table.Tbody>
      </Table>
    </Table.ScrollContainer>
  )
}
