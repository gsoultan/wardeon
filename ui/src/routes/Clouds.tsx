// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// Accounts in clouds whose logs the hub reads, and how it is with each.

import { ActionIcon, Alert, Badge, Button, Group, Loader, Menu, Stack, Table, Text, Title } from '@mantine/core'
import { IconDotsVertical, IconPencil, IconPlayerPause, IconPlayerPlay, IconPlus, IconRefresh, IconTrash } from '@tabler/icons-react'
import { useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { CloudDialog, CLOUDS, useChange, type Task } from '../components/CloudDialog'
import { TextLink } from '../components/TextLink'
import { Role } from '../gen/wardeon/v1/access_pb'
import type { CloudAccount, CloudAccountStatus } from '../gen/wardeon/v1/cloud_pb'
import { MAX_ACCOUNTS, sourceOf, state } from '../lib/clouds'
import { ago, count, searchFor, sentence, time } from '../lib/format'
import { call, clouds } from '../lib/hub'
import { sessionQuery } from '../queryClient'

export default function Clouds() {
  const [task, setTask] = useState<Task | null>(null)
  const mayChange = useQuery(sessionQuery).data?.session?.role === Role.ADMIN
  const list = useQuery({
    queryKey: [...CLOUDS, 'list'],
    queryFn: ({ signal }) => call(() => clouds.listCloudAccounts({}, { signal, timeoutMs: 10_000 })),
    // Reading one takes some seconds, and somebody waits for it.
    refetchInterval: (q) => (q.state.data?.accounts.some((a) => a.isReading) ? 2_000 : 30_000),
  })
  const turn = useChange((a: CloudAccount) => clouds.setCloudAccount({ account: { ...a, enabled: !a.enabled } }, { timeoutMs: 10_000 }))
  const read = useChange((a: CloudAccount) => clouds.readCloudAccount({ id: a.id }, { timeoutMs: 10_000 }))
  const rows = list.data?.accounts ?? []

  return (
    <Stack gap="lg">
      <Group justify="space-between">
        <Title order={1}>Clouds</Title>
        <Group gap="xs">
          {list.isFetching && <Loader size="xs" aria-label="Refreshing" />}
          {mayChange && <Button leftSection={<IconPlus size={16} aria-hidden />} disabled={rows.length >= MAX_ACCOUNTS} onClick={() => setTask({ do: 'add' })}>Add an account</Button>}
        </Group>
      </Group>
      {turn.isError && <Alert color="red" title={`${turn.variables.name} is not changed`} role="alert">{turn.error.message}</Alert>}
      {read.isError && <Alert color="red" title={`${read.variables.name} is not read`} role="alert">{read.error.message}</Alert>}
      {list.data !== undefined && list.data.unreadable > 0 && (
        <Alert color="yellow" title={`${count(list.data.unreadable, 'account')} cannot be used`}>This version of Wardeon does not know them, so nothing of them is read. They are kept for a newer one.</Alert>
      )}
      {list.isPending ? (
        <Group gap="xs"><Loader size="xs" /><Text>Loading cloud accounts…</Text></Group>
      ) : list.isError ? (
        <Alert color="red" title="Cloud accounts could not be loaded">{list.error.message}</Alert>
      ) : rows.length === 0 ? (
        <Alert color="gray" title="No cloud accounts">
          {mayChange ? 'Add one, and Wardeon reads what is done in it: who signs in, who makes a key, who opens a port or turns off the log. For now that is AWS.' : 'With one, Wardeon reads what is done in it: who signs in, who makes a key, who opens a port or turns off the log. An administrator can add one.'}
        </Alert>
      ) : (
        <>
          <Text size="sm" c="dimmed">{count(rows.length, 'account')}. The hub looks every five minutes. AWS itself takes five to fifteen minutes to write down what was done. Entries are counted from when the hub started.</Text>
          <AccountTable rows={rows} act={mayChange ? setTask : undefined} turn={turn.mutate} read={read.mutate} />
        </>
      )}
      <CloudDialog task={task} close={() => setTask(null)} />
    </Stack>
  )
}

interface TableProps {
  rows: readonly CloudAccountStatus[]
  act: ((t: Task) => void) | undefined
  turn: (a: CloudAccount) => void
  read: (a: CloudAccount) => void
}

function AccountTable({ rows, act, turn, read }: TableProps) {
  return (
    <Table.ScrollContainer minWidth={760}>
      <Table highlightOnHover>
        <Table.Thead>
          <Table.Tr>
            <Table.Th>State</Table.Th>
            <Table.Th w="55%">Account</Table.Th>
            <Table.Th>Read</Table.Th>
            <Table.Th>Entries</Table.Th>
            {act && <Table.Th w={40} aria-label="Actions" />}
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {rows.map((s) => {
            const a = s.account
            if (a === undefined) return null
            const { label, color } = state(s)
            return (
              <Table.Tr key={String(a.id)}>
                <Table.Td><Badge variant="light" miw="max-content" color={color}>{label}</Badge></Table.Td>
                <Table.Td>
                  <TextLink to="/search" search={{ q: searchFor('agent.name', a.name) }} fw={500} style={{ wordBreak: 'break-word' }}>{a.name}</TextLink>
                  <Text size="sm" style={{ wordBreak: 'break-word' }}>{sourceOf(a)}</Text>
                  {s.leftOut > 0 && <Text size="sm" c="dimmed" style={{ wordBreak: 'break-word' }}>Left out: {count(s.leftOut, 'file')} the hub could not read, the last of them {s.leftOutLast}</Text>}
                  {a.enabled && s.problem !== '' && <Text size="sm" c="red" style={{ wordBreak: 'break-word' }}>{sentence(s.problem)}</Text>}
                  <Text size="sm" c="dimmed" title={time(s.changedUnixNanos)}>Set up by {s.by}, {ago(s.changedUnixNanos)}</Text>
                </Table.Td>
                <Table.Td>
                  {s.readUnixNanos === 0n ? <Text size="sm" c="dimmed">not yet</Text> : <Text size="sm" title={time(s.readUnixNanos)}>{ago(s.readUnixNanos)}</Text>}
                </Table.Td>
                <Table.Td>
                  <Text size="sm">{s.entries.toLocaleString()}</Text>
                  {s.lastUnixNanos !== 0n && <Text size="sm" c="dimmed" title={time(s.lastUnixNanos)}>{ago(s.lastUnixNanos)}</Text>}
                </Table.Td>
                {act && (
                  <Table.Td>
                    <Menu position="bottom-end">
                      <Menu.Target>
                        <ActionIcon variant="subtle" color="gray" aria-label={`Actions for ${a.name}`}><IconDotsVertical size={16} aria-hidden /></ActionIcon>
                      </Menu.Target>
                      <Menu.Dropdown>
                        <Menu.Item leftSection={<IconPencil size={16} aria-hidden />} onClick={() => act({ do: 'change', account: s })}>Change</Menu.Item>
                        {a.enabled && <Menu.Item leftSection={<IconRefresh size={16} aria-hidden />} disabled={s.isReading} onClick={() => read(a)}>Read it now</Menu.Item>}
                        <Menu.Item leftSection={a.enabled ? <IconPlayerPause size={16} aria-hidden /> : <IconPlayerPlay size={16} aria-hidden />} onClick={() => turn(a)}>{a.enabled ? 'Turn off' : 'Turn on'}</Menu.Item>
                        <Menu.Item color="red" leftSection={<IconTrash size={16} aria-hidden />} onClick={() => act({ do: 'remove', account: s })}>Remove</Menu.Item>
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
