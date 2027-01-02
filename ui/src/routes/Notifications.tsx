// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// Where new alerts are sent, and how each channel is doing.

import { ActionIcon, Alert, Badge, Button, Group, Loader, Menu, Stack, Table, Text, Title } from '@mantine/core'
import { notifications } from '@mantine/notifications'
import { IconBell, IconBellOff, IconDotsVertical, IconPencil, IconPlus, IconSend, IconTrash } from '@tabler/icons-react'
import { useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { CHANNELS, ChannelDialog, useChange, useTest, type Task } from '../components/ChannelDialog'
import { Role } from '../gen/wardeon/v1/access_pb'
import type { Channel, ChannelStatus } from '../gen/wardeon/v1/notify_pb'
import { MAX_CHANNELS, nextTry, state, whereTo, which } from '../lib/channels'
import { ago, count, sentence, time } from '../lib/format'
import { call, channels } from '../lib/hub'
import { sessionQuery } from '../queryClient'

export default function Notifications() {
  const role = useQuery(sessionQuery).data?.session?.role

  return role === Role.ADMIN ? <Channels /> : (
    <Stack gap="lg">
      <Title order={1}>Notifications</Title>
      <Alert color="gray" title="Only an administrator sees this">Where alerts are sent is set by an administrator of this hub.</Alert>
    </Stack>
  )
}

function Channels() {
  const [task, setTask] = useState<Task | null>(null)
  const list = useQuery({
    queryKey: CHANNELS,
    queryFn: ({ signal }) => call(() => channels.listChannels({}, { signal, timeoutMs: 10_000 })),
    refetchInterval: 30_000,
  })
  const turn = useChange((c: Channel) => channels.setChannel({ channel: { ...c, enabled: !c.enabled } }, { timeoutMs: 10_000 }))
  const test = useTest(({ name }) => notifications.show({ title: 'The test was sent', message: `Check that it arrived in ${name}.` }))
  const held = list.data?.channels.length ?? 0

  return (
    <Stack gap="lg">
      <Group justify="space-between">
        <Title order={1}>Notifications</Title>
        <Group gap="xs">
          {list.isFetching && <Loader size="xs" aria-label="Refreshing" />}
          <Button leftSection={<IconPlus size={16} aria-hidden />} disabled={held >= MAX_CHANNELS} onClick={() => setTask({ do: 'add' })}>Add a channel</Button>
        </Group>
      </Group>
      {turn.isError && <Alert color="red" title={`${turn.variables.name} is not changed`} role="alert">{turn.error.message}</Alert>}
      {test.isError && <Alert color="red" title={`The test did not arrive in ${test.variables.name}`} role="alert" withCloseButton closeButtonLabel="Close" onClose={test.reset}>{test.error.message}</Alert>}
      {list.data !== undefined && list.data.unreadable > 0 && (
        <Alert color="yellow" title={`${count(list.data.unreadable, 'channel')} cannot be used`}>This version of Wardeon does not know the kind. A newer one does, and they are kept for it.</Alert>
      )}
      {list.isPending ? (
        <Group gap="xs"><Loader size="xs" /><Text>Loading channels…</Text></Group>
      ) : list.isError ? (
        <Alert color="red" title="Channels could not be loaded">{list.error.message}</Alert>
      ) : held === 0 ? (
        <Alert color="gray" title="Nobody is told of a new alert">It waits here until somebody looks. Add a Telegram chat, an email address or a webhook, and it is sent there.</Alert>
      ) : (
        <>
          <Text size="sm" c="dimmed">A new alert is sent within seconds. While more keep coming, people get them together, at most 10 minutes apart; a webhook gets each by itself.</Text>
          <ChannelTable rows={list.data.channels} act={setTask} turn={turn.mutate} test={test.mutate} testing={test.isPending ? test.variables.id : undefined} />
        </>
      )}
      <ChannelDialog task={task} close={() => setTask(null)} />
    </Stack>
  )
}

interface TableProps {
  rows: readonly ChannelStatus[]
  act: (t: Task) => void
  turn: (c: Channel) => void
  test: (c: Channel) => void
  /** The channel a test is on its way through. */
  testing: bigint | undefined
}

function ChannelTable({ rows, act, turn, test, testing }: TableProps) {
  return (
    <Table.ScrollContainer minWidth={640}>
      <Table highlightOnHover>
        <Table.Thead>
          <Table.Tr>
            <Table.Th>State</Table.Th>
            <Table.Th w="55%">Channel</Table.Th>
            <Table.Th>Gets</Table.Th>
            <Table.Th>Last alert sent</Table.Th>
            <Table.Th w={40} aria-label="Actions" />
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {rows.map((s) => {
            const c = s.channel
            if (c === undefined) return null
            const { label, color } = state(s)
            return (
              <Table.Tr key={String(c.id)}>
                <Table.Td><Badge variant="light" miw="max-content" color={color}>{label}</Badge></Table.Td>
                <Table.Td>
                  <Text fw={500} style={{ wordBreak: 'break-word' }}>{c.name}</Text>
                  <Text size="sm" c="dimmed" style={{ wordBreak: 'break-word' }}>{whereTo(c)}</Text>
                  {c.enabled && s.problem !== '' && <Text size="sm" c="red" style={{ wordBreak: 'break-word' }}>{sentence(s.problem)} {nextTry(s.retryUnixNanos)}</Text>}
                  {testing === c.id && <Group gap="xs" role="status"><Loader size="xs" /><Text size="sm">Sending a test…</Text></Group>}
                </Table.Td>
                <Table.Td><Text size="sm">{c.onlyReports ? 'only reports' : which(c.minSeverity)}</Text></Table.Td>
                <Table.Td>
                  {s.sentUnixNanos === 0n ? <Text size="sm" c="dimmed">{c.onlyReports ? 'none' : 'none yet'}</Text> : <Text size="sm" title={time(s.sentUnixNanos)}>{ago(s.sentUnixNanos)}</Text>}
                </Table.Td>
                <Table.Td>
                  <Menu position="bottom-end">
                    <Menu.Target>
                      <ActionIcon variant="subtle" color="gray" aria-label={`Actions for ${c.name}`}><IconDotsVertical size={16} aria-hidden /></ActionIcon>
                    </Menu.Target>
                    <Menu.Dropdown>
                      <Menu.Item leftSection={<IconSend size={16} aria-hidden />} disabled={testing !== undefined} onClick={() => test(c)}>Send a test</Menu.Item>
                      <Menu.Item leftSection={<IconPencil size={16} aria-hidden />} onClick={() => act({ do: 'change', channel: c })}>Change</Menu.Item>
                      <Menu.Item leftSection={c.enabled ? <IconBellOff size={16} aria-hidden /> : <IconBell size={16} aria-hidden />} onClick={() => turn(c)}>{c.enabled ? 'Turn off' : 'Turn on'}</Menu.Item>
                      <Menu.Item color="red" leftSection={<IconTrash size={16} aria-hidden />} onClick={() => act({ do: 'remove', channel: c })}>Remove</Menu.Item>
                    </Menu.Dropdown>
                  </Menu>
                </Table.Td>
              </Table.Tr>
            )
          })}
        </Table.Tbody>
      </Table>
    </Table.ScrollContainer>
  )
}
