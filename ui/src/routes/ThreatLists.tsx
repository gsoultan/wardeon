// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// Lists of addresses, domains and files that are known to be bad, how the hub
// is with each, and how often something on it was met.

import { ActionIcon, Alert, Badge, Button, Group, Loader, Menu, Stack, Table, Text, Title } from '@mantine/core'
import { IconDotsVertical, IconPencil, IconPlayerPause, IconPlayerPlay, IconPlus, IconRefresh, IconTrash } from '@tabler/icons-react'
import { useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { TextLink } from '../components/TextLink'
import { CHANGE_MS, ThreatListDialog, THREATS, useChange, type Task } from '../components/ThreatListDialog'
import { Role } from '../gen/wardeon/v1/access_pb'
import type { ThreatList, ThreatListStatus } from '../gen/wardeon/v1/threat_pb'
import { ago, count, searchFor, sentence, time } from '../lib/format'
import { call, threats } from '../lib/hub'
import { holds, MAX_LISTS, sourceOf, state } from '../lib/threats'
import { sessionQuery } from '../queryClient'

export default function ThreatLists() {
  const [task, setTask] = useState<Task | null>(null)
  const mayChange = useQuery(sessionQuery).data?.session?.role === Role.ADMIN
  const list = useQuery({
    queryKey: [...THREATS, 'list'],
    queryFn: ({ signal }) => call(() => threats.listThreatLists({}, { signal, timeoutMs: 10_000 })),
    // Getting one takes some seconds, and somebody waits for it.
    refetchInterval: (q) => (q.state.data?.lists.some((l) => l.isGetting) ? 2_000 : 30_000),
  })
  const turn = useChange((l: ThreatList) => threats.setThreatList({ list: { ...l, enabled: !l.enabled } }, { timeoutMs: CHANGE_MS }))
  const refresh = useChange((l: ThreatList) => threats.refreshThreatList({ id: l.id }, { timeoutMs: 10_000 }))
  const rows = list.data?.lists ?? []

  return (
    <Stack gap="lg">
      <Group justify="space-between">
        <Title order={1}>Threat lists</Title>
        <Group gap="xs">
          {list.isFetching && <Loader size="xs" aria-label="Refreshing" />}
          {mayChange && <Button leftSection={<IconPlus size={16} aria-hidden />} disabled={rows.length >= MAX_LISTS} onClick={() => setTask({ do: 'add' })}>Add a list</Button>}
        </Group>
      </Group>
      {turn.isError && <Alert color="red" title={`${turn.variables.name} is not changed`} role="alert">{turn.error.message}</Alert>}
      {refresh.isError && <Alert color="red" title={`${refresh.variables.name} is not got`} role="alert">{refresh.error.message}</Alert>}
      {list.data !== undefined && list.data.unreadable > 0 && (
        <Alert color="yellow" title={`${count(list.data.unreadable, 'list')} cannot be used`}>This version of Wardeon cannot read them, so nothing is held against them. They are kept for a newer one.</Alert>
      )}
      {list.isPending ? (
        <Group gap="xs"><Loader size="xs" /><Text>Loading threat lists…</Text></Group>
      ) : list.isError ? (
        <Alert color="red" title="Threat lists could not be loaded">{list.error.message}</Alert>
      ) : rows.length === 0 ? (
        <Alert color="gray" title="No threat lists">
          {mayChange ? 'Add one, and Wardeon raises an alert when a host of yours talks to an address or a domain on it, when somebody signs in from one, and when a file on it turns up.' : 'With one, Wardeon raises an alert when a host of yours talks to an address or a domain on it, when somebody signs in from one, and when a file on it turns up. An administrator can add one.'}
        </Alert>
      ) : (
        <>
          <Text size="sm" c="dimmed">{count(rows.length, 'list')}. An event that names something on one says so, and raises an alert if a host of yours talked to it, somebody signed in from it, or it is a file. That such an address came by is no alert. Met is counted from when the hub started.</Text>
          <ListTable rows={rows} act={mayChange ? setTask : undefined} turn={turn.mutate} refresh={refresh.mutate} />
        </>
      )}
      <ThreatListDialog task={task} close={() => setTask(null)} />
    </Stack>
  )
}

interface TableProps {
  rows: readonly ThreatListStatus[]
  act: ((t: Task) => void) | undefined
  turn: (l: ThreatList) => void
  refresh: (l: ThreatList) => void
}

function ListTable({ rows, act, turn, refresh }: TableProps) {
  return (
    <Table.ScrollContainer minWidth={760}>
      <Table highlightOnHover>
        <Table.Thead>
          <Table.Tr>
            <Table.Th>State</Table.Th>
            <Table.Th w="55%">List</Table.Th>
            <Table.Th>Got</Table.Th>
            <Table.Th>Met</Table.Th>
            {act && <Table.Th w={40} aria-label="Actions" />}
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {rows.map((s) => {
            const l = s.list
            if (l === undefined) return null
            const { label, color } = state(s)
            return (
              <Table.Tr key={String(l.id)}>
                <Table.Td><Badge variant="light" miw="max-content" color={color}>{label}</Badge></Table.Td>
                <Table.Td>
                  <Text fw={500} style={{ wordBreak: 'break-word' }}>{l.name}</Text>
                  <Text size="sm" style={{ wordBreak: 'break-word' }}>{sourceOf(s)}</Text>
                  {(!l.isWeb || s.gotUnixNanos !== 0n) && <Text size="sm" c="dimmed">On it: {holds(s)}{s.leftOut > 0 && `. Left out: ${count(s.leftOut, 'line')} of another kind`}</Text>}
                  {l.enabled && s.problem !== '' && <Text size="sm" c="red" style={{ wordBreak: 'break-word' }}>{sentence(s.problem)}</Text>}
                  <Text size="sm" c="dimmed" title={time(s.changedUnixNanos)}>Set up by {s.by}, {ago(s.changedUnixNanos)}</Text>
                </Table.Td>
                <Table.Td>
                  {s.gotUnixNanos === 0n ? <Text size="sm" c="dimmed">{l.isWeb ? 'not yet' : 'written here'}</Text> : <Text size="sm" title={time(s.gotUnixNanos)}>{ago(s.gotUnixNanos)}</Text>}
                </Table.Td>
                <Table.Td>
                  {s.hits === 0n ? <Text size="sm">0</Text> : <TextLink to="/search" search={{ q: searchFor('threat.feed.name', l.name) }} size="sm">{s.hits.toLocaleString()}</TextLink>}
                  {s.lastHitUnixNanos !== 0n && <Text size="sm" c="dimmed" title={time(s.lastHitUnixNanos)}>{ago(s.lastHitUnixNanos)}</Text>}
                </Table.Td>
                {act && (
                  <Table.Td>
                    <Menu position="bottom-end">
                      <Menu.Target>
                        <ActionIcon variant="subtle" color="gray" aria-label={`Actions for ${l.name}`}><IconDotsVertical size={16} aria-hidden /></ActionIcon>
                      </Menu.Target>
                      <Menu.Dropdown>
                        <Menu.Item leftSection={<IconPencil size={16} aria-hidden />} onClick={() => act({ do: 'change', list: s })}>Change</Menu.Item>
                        {l.isWeb && l.enabled && <Menu.Item leftSection={<IconRefresh size={16} aria-hidden />} disabled={s.isGetting} onClick={() => refresh(l)}>Get it now</Menu.Item>}
                        <Menu.Item leftSection={l.enabled ? <IconPlayerPause size={16} aria-hidden /> : <IconPlayerPlay size={16} aria-hidden />} onClick={() => turn(l)}>{l.enabled ? 'Turn off' : 'Turn on'}</Menu.Item>
                        <Menu.Item color="red" leftSection={<IconTrash size={16} aria-hidden />} onClick={() => act({ do: 'remove', list: s })}>Remove</Menu.Item>
                      </Menu.Dropdown>
                    </Menu>
                  </Table.Td>
                )}
              </Table.Tr>
            )
          })}
        </Table.Tbody>
      </Table>
    </Table.ScrollContainer>
  )
}
