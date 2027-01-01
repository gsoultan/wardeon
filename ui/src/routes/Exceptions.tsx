// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// What raises no alert, who made it so and why, and how much it holds back.

import { ActionIcon, Alert, Badge, Group, Loader, Menu, Stack, Table, Text, TextInput, Title } from '@mantine/core'
import { IconDotsVertical, IconTrash } from '@tabler/icons-react'
import { useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { ExceptionDialog, EXCEPTIONS, type Task } from '../components/ExceptionDialog'
import { Role } from '../gen/wardeon/v1/access_pb'
import type { Exception } from '../gen/wardeon/v1/exception_pb'
import { hasEnded, last, lastDay, matching, ruleOf, state, words } from '../lib/exceptions'
import { ago, count, sentence, time } from '../lib/format'
import { call, exceptions } from '../lib/hub'
import { sessionQuery } from '../queryClient'

const MAX_FILTER = 100

export default function Exceptions() {
  const [filter, setFilter] = useState('')
  const [task, setTask] = useState<Task | null>(null)
  const mayChange = useQuery(sessionQuery).data?.session?.role === Role.ADMIN
  const list = useQuery({
    queryKey: EXCEPTIONS,
    queryFn: ({ signal }) => call(() => exceptions.listExceptions({}, { signal, timeoutMs: 10_000 })),
    refetchInterval: 30_000,
  })
  const all = list.data?.exceptions ?? []
  const rows = matching(all, filter)

  return (
    <Stack gap="lg">
      <Group justify="space-between">
        <Title order={1}>Exceptions</Title>
        {list.isFetching && <Loader size="xs" aria-label="Refreshing" />}
      </Group>
      {list.data !== undefined && list.data.unreadable > 0 && (
        <Alert color="yellow" title={`${count(list.data.unreadable, 'exception')} cannot be used`}>This version of Wardeon cannot read them, so what they cover raises alerts. They are kept for a newer one.</Alert>
      )}
      <TextInput label="Filter" placeholder="Part of a rule, a value or a reason" maxLength={MAX_FILTER} value={filter} onChange={(e) => setFilter(e.currentTarget.value)} />
      {list.isPending ? (
        <Group gap="xs"><Loader size="xs" /><Text>Loading exceptions…</Text></Group>
      ) : list.isError ? (
        <Alert color="red" title="Exceptions could not be loaded">{list.error.message}</Alert>
      ) : all.length === 0 ? (
        <Alert color="gray" title="No exceptions">
          {mayChange ? 'No alert is held back. If one needs nobody, such as that of a scanner of your own, open it and choose Do not raise again.' : 'No alert is held back. An administrator can make an exception of one that needs nobody.'}
        </Alert>
      ) : rows.length === 0 ? (
        <Alert color="gray" title="No exceptions match">Try part of a rule or a value, or clear the filter.</Alert>
      ) : (
        <>
          <Text size="sm" c="dimmed">{count(rows.length, 'exception')}. What one covers is stored and found, and raises no alert. Held back is counted from when the hub started.</Text>
          <ExceptionTable rows={rows} act={mayChange ? setTask : undefined} />
        </>
      )}
      <ExceptionDialog task={task} close={() => setTask(null)} />
    </Stack>
  )
}

function ExceptionTable({ rows, act }: { rows: readonly Exception[]; act: ((t: Task) => void) | undefined }) {
  return (
    <Table.ScrollContainer minWidth={760}>
      <Table highlightOnHover>
        <Table.Thead>
          <Table.Tr>
            <Table.Th>State</Table.Th>
            <Table.Th w="55%">Raises no alert</Table.Th>
            <Table.Th>Last day</Table.Th>
            <Table.Th>Held back</Table.Th>
            {act && <Table.Th w={40} aria-label="Actions" />}
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {rows.map((e) => {
            const { label, color } = state(e)
            return (
              <Table.Tr key={String(e.id)}>
                <Table.Td><Badge variant="light" miw="max-content" color={color}>{label}</Badge></Table.Td>
                <Table.Td>
                  <Text fw={500} style={{ wordBreak: 'break-word' }}>{ruleOf(e)}</Text>
                  {e.conditions.map((c, i) => <Text key={i} size="sm" ff="monospace" style={{ wordBreak: 'break-word' }}>{i > 0 && 'and '}{words(c)}</Text>)}
                  {e.problem !== '' && !hasEnded(e) && <Text size="sm" c="red" style={{ wordBreak: 'break-word' }}>{sentence(e.problem)}</Text>}
                  <Text size="sm" c="dimmed" style={{ whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>{e.reason}</Text>
                  <Text size="sm" c="dimmed" title={time(e.createdUnixNanos)}>Added by {e.by}, {ago(e.createdUnixNanos)}</Text>
                </Table.Td>
                <Table.Td>
                  {e.untilUnixNanos === 0n ? <Text size="sm" c="dimmed">none</Text> : <Text size="sm" title={time(last(e.untilUnixNanos))}>{lastDay(e.untilUnixNanos)}</Text>}
                </Table.Td>
                <Table.Td>
                  <Text size="sm">{e.held.toLocaleString()}</Text>
                  {e.lastHeldUnixNanos !== 0n && <Text size="sm" c="dimmed" title={time(e.lastHeldUnixNanos)}>{ago(e.lastHeldUnixNanos)}</Text>}
                </Table.Td>
                {act && (
                  <Table.Td>
                    <Menu position="bottom-end">
                      <Menu.Target>
                        <ActionIcon variant="subtle" color="gray" aria-label={`Actions for ${ruleOf(e)}, ${e.conditions.map(words).join(' and ')}`}><IconDotsVertical size={16} aria-hidden /></ActionIcon>
                      </Menu.Target>
                      <Menu.Dropdown>
                        <Menu.Item color="red" leftSection={<IconTrash size={16} aria-hidden />} onClick={() => act({ do: 'remove', exception: e })}>Remove</Menu.Item>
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
