// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// What hosts do by themselves at an alert, who set it up, and how often it ran.

import { ActionIcon, Alert, Badge, Button, Group, Loader, Menu, Stack, Table, Text, Title } from '@mantine/core'
import { IconDotsVertical, IconPencil, IconPlayerPause, IconPlayerPlay, IconPlus, IconTrash } from '@tabler/icons-react'
import { useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { PlaybookDialog, PLAYBOOKS, useChange, type Task } from '../components/PlaybookDialog'
import { Role } from '../gen/wardeon/v1/access_pb'
import type { Playbook, PlaybookStatus } from '../gen/wardeon/v1/playbook_pb'
import { ago, count, sentence, time } from '../lib/format'
import { call, playbooks } from '../lib/hub'
import { does, MAX_PLAYBOOKS, rulesOf, state } from '../lib/playbooks'
import { sessionQuery } from '../queryClient'

export default function Playbooks() {
  const [task, setTask] = useState<Task | null>(null)
  const mayChange = useQuery(sessionQuery).data?.session?.role === Role.ADMIN
  const list = useQuery({
    queryKey: [...PLAYBOOKS, 'list'],
    queryFn: ({ signal }) => call(() => playbooks.listPlaybooks({}, { signal, timeoutMs: 10_000 })),
    refetchInterval: 30_000,
  })
  const turn = useChange((p: Playbook) => playbooks.setPlaybook({ playbook: { ...p, enabled: !p.enabled } }, { timeoutMs: 10_000 }))
  const rows = list.data?.playbooks ?? []

  return (
    <Stack gap="lg">
      <Group justify="space-between">
        <Title order={1}>Playbooks</Title>
        <Group gap="xs">
          {list.isFetching && <Loader size="xs" aria-label="Refreshing" />}
          {mayChange && <Button leftSection={<IconPlus size={16} aria-hidden />} disabled={rows.length >= MAX_PLAYBOOKS} onClick={() => setTask({ do: 'add' })}>Add a playbook</Button>}
        </Group>
      </Group>
      {turn.isError && <Alert color="red" title={`${turn.variables.name} is not changed`} role="alert">{turn.error.message}</Alert>}
      {list.data !== undefined && list.data.unreadable > 0 && (
        <Alert color="yellow" title={`${count(list.data.unreadable, 'playbook')} cannot be used`}>This version of Wardeon cannot read them, so they do nothing. They are kept for a newer one.</Alert>
      )}
      {list.isPending ? (
        <Group gap="xs"><Loader size="xs" /><Text>Loading playbooks…</Text></Group>
      ) : list.isError ? (
        <Alert color="red" title="Playbooks could not be loaded">{list.error.message}</Alert>
      ) : rows.length === 0 ? (
        <Alert color="gray" title="Nothing is done by itself">
          {mayChange ? 'An alert waits until somebody acts on it. Add a playbook, and hosts block the address, lock the account or are cut off as soon as a rule raises one.' : 'An alert waits until somebody acts on it. An administrator can have hosts act as soon as a rule raises one.'}
        </Alert>
      ) : (
        <>
          <Text size="sm" c="dimmed">{count(rows.length, 'playbook')}. What they ask for is on the page Responses. What somebody undid is not asked for again within a day, and where somebody who is signed in comes from is never blocked. Ran is counted from when the hub started.</Text>
          <PlaybookTable rows={rows} act={mayChange ? setTask : undefined} turn={turn.mutate} />
        </>
      )}
      <PlaybookDialog task={task} close={() => setTask(null)} />
    </Stack>
  )
}

interface TableProps {
  rows: readonly PlaybookStatus[]
  act: ((t: Task) => void) | undefined
  turn: (p: Playbook) => void
}

function PlaybookTable({ rows, act, turn }: TableProps) {
  return (
    <Table.ScrollContainer minWidth={760}>
      <Table highlightOnHover>
        <Table.Thead>
          <Table.Tr>
            <Table.Th>State</Table.Th>
            <Table.Th w="60%">Playbook</Table.Th>
            <Table.Th>An hour</Table.Th>
            <Table.Th>Ran</Table.Th>
            {act && <Table.Th w={40} aria-label="Actions" />}
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {rows.map((s) => {
            const p = s.playbook
            if (p === undefined) return null
            const { label, color } = state(p)
            return (
              <Table.Tr key={String(p.id)}>
                <Table.Td><Badge variant="light" miw="max-content" color={color}>{label}</Badge></Table.Td>
                <Table.Td>
                  <Text fw={500} style={{ wordBreak: 'break-word' }}>{p.name}</Text>
                  <Text size="sm">{does(p)}</Text>
                  <Text size="sm" c="dimmed" lineClamp={4} title={rulesOf(s)} style={{ wordBreak: 'break-word' }}>At an alert of: {rulesOf(s)}</Text>
                  {p.keep.length > 0 && <Text size="sm" c="dimmed" lineClamp={4} title={p.keep.join(', ')} style={{ wordBreak: 'break-word' }}>Leaves alone: {p.keep.join(', ')}</Text>}
                  {p.enabled && s.problem !== '' && <Text size="sm" c="red" title={time(s.problemUnixNanos)} style={{ wordBreak: 'break-word' }}>Did nothing {ago(s.problemUnixNanos)}: {sentence(s.problem)}</Text>}
                  <Text size="sm" c="dimmed" title={time(s.changedUnixNanos)}>Set up by {s.by}, {ago(s.changedUnixNanos)}</Text>
                </Table.Td>
                <Table.Td><Text size="sm">{count(p.mostPerHour, 'alert')} at most</Text></Table.Td>
                <Table.Td>
                  <Text size="sm">{s.runs.toLocaleString()}</Text>
                  {s.lastRunUnixNanos !== 0n && <Text size="sm" c="dimmed" title={time(s.lastRunUnixNanos)}>{ago(s.lastRunUnixNanos)}</Text>}
                </Table.Td>
                {act && (
                  <Table.Td>
                    <Menu position="bottom-end">
                      <Menu.Target>
                        <ActionIcon variant="subtle" color="gray" aria-label={`Actions for ${p.name}`}><IconDotsVertical size={16} aria-hidden /></ActionIcon>
                      </Menu.Target>
                      <Menu.Dropdown>
                        <Menu.Item leftSection={<IconPencil size={16} aria-hidden />} onClick={() => act({ do: 'change', playbook: p })}>Change</Menu.Item>
                        <Menu.Item leftSection={p.enabled ? <IconPlayerPause size={16} aria-hidden /> : <IconPlayerPlay size={16} aria-hidden />} onClick={() => turn(p)}>{p.enabled ? 'Turn off' : 'Turn on'}</Menu.Item>
                        <Menu.Item color="red" leftSection={<IconTrash size={16} aria-hidden />} onClick={() => act({ do: 'remove', playbook: p })}>Remove</Menu.Item>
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
