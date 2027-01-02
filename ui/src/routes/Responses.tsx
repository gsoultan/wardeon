// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// What hosts were asked to do, who asked and agreed, and what came of it.

import { ActionIcon, Alert, Badge, Button, Code, Group, Loader, Menu, SegmentedControl, Stack, Table, Text, Title } from '@mantine/core'
import { IconArrowBackUp, IconDotsVertical, IconGavel, IconShieldBolt } from '@tabler/icons-react'
import { useInfiniteQuery, useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { ActionDialog, type Task } from '../components/ActionDialog'
import { TextLink } from '../components/TextLink'
import { ActionState, type Action } from '../gen/wardeon/v1/response_pb'
import { ago, count, sentence, time } from '../lib/format'
import { call, responses } from '../lib/hub'
import { allows, asker, canAsk, choices, firstKind, isMoving, length, order, respondersQuery, RESPONSES, STATE } from '../lib/responses'
import { mayWork } from '../lib/work'
import { sessionQuery } from '../queryClient'

const LIMIT = 50
/** At most this many pages are held and drawn. */
const MAX_PAGES = 20

export default function Responses() {
  const [show, setShow] = useState<'current' | 'all'>('current')
  const [task, setTask] = useState<Task | null>(null)
  const role = useQuery(sessionQuery).data?.session?.role
  const hosts = useQuery(respondersQuery)
  const list = useInfiniteQuery({
    queryKey: [...RESPONSES, 'list', show],
    queryFn: ({ signal, pageParam }) => call(() => responses.listActions({ current: show === 'current', limit: LIMIT, offset: pageParam }, { signal, timeoutMs: 10_000 })),
    initialPageParam: 0,
    getNextPageParam: (last, pages) => {
      const held = pages.reduce((n, p) => n + p.actions.length, 0)
      return held >= last.total || last.actions.length === 0 || pages.length >= MAX_PAGES ? undefined : held
    },
    // A host answers within seconds. Not while someone reads further pages:
    // each would be asked for again.
    refetchInterval: (q) => {
      const pages = q.state.data?.pages ?? []
      return pages.length > 1 ? false : pages.some((p) => p.actions.some(isMoving)) ? 3_000 : 30_000
    },
  })
  const rows = list.data?.pages.flatMap((p) => p.actions) ?? []
  const total = list.data?.pages.at(-1)?.total ?? 0
  const waiting = list.data?.pages.at(-1)?.waiting ?? 0
  const able = hosts.data?.responders ?? []

  return (
    <Stack gap="lg">
      <Group justify="space-between">
        <Title order={1}>Responses</Title>
        <Group gap="xs">
          {list.isFetching && <Loader size="xs" aria-label="Refreshing" />}
          <SegmentedControl aria-label="What to list" size="xs" value={show} onChange={(v) => setShow(v as typeof show)} data={[{ value: 'current', label: 'Now' }, { value: 'all', label: 'All' }]} />
          {mayWork(role) && canAsk(able) && <Button leftSection={<IconShieldBolt size={16} aria-hidden />} onClick={() => setTask({ do: 'start', known: { kind: firstKind(able) } })}>Act on a host</Button>}
        </Group>
      </Group>
      {waiting > 0 && <Alert color="yellow" title={`${count(waiting, 'action')} to be decided`}>Nothing is done until an administrator agrees. What nobody decides about within a day is dropped.</Alert>}
      {hosts.isError ? (
        <Alert color="red" title="The hosts could not be loaded">{hosts.error.message}</Alert>
      ) : hosts.isSuccess && able.length === 0 ? (
        <Alert color="gray" title="No host lets the hub act on it">To allow it, put <Code>WARDEON_AGENT_RESPOND=all</Code> in <Code>/etc/wardeon/agent.env</Code> on the host, or in <Code>{'C:\\ProgramData\\Wardeon\\agent.env'}</Code> on Windows, and restart its agent. The file says what else can be chosen. A Gateon gateway blocks addresses: there it is Let the hub block addresses, under Settings, Integrations, Wardeon.</Alert>
      ) : hosts.isSuccess && (
        <Text size="sm" c="dimmed" lineClamp={4} title={able.map(allows).join(', ')} style={{ wordBreak: 'break-word' }}>Hosts that let the hub act on them: {able.map(allows).join(', ')}.</Text>
      )}
      {list.isPending ? (
        <Group gap="xs"><Loader size="xs" /><Text>Loading responses…</Text></Group>
      ) : list.isError ? (
        <Alert color="red" title="Responses could not be loaded">{list.error.message}</Alert>
      ) : rows.length === 0 ? (
        <Alert color="gray" title={show === 'current' ? 'Nothing is in force' : 'Nothing was asked for yet'}>{canAsk(able) && mayWork(role) ? 'Choose Act on a host here, on an alert or on the page of a host. A process is stopped from where it is listed there.' : 'What hosts are asked to do, such as to block an address, is listed here with who asked for it and what came of it.'}</Alert>
      ) : (
        <>
          <Text size="sm" c="dimmed">{count(total, 'action')}{show === 'current' && ', with what was not done within the last day'}.</Text>
          <ActionTable rows={rows} role={role} act={setTask} />
          {list.hasNextPage && (
            <Group>
              <Button variant="default" loading={list.isFetchingNextPage} onClick={() => void list.fetchNextPage()}>Show more responses</Button>
            </Group>
          )}
        </>
      )}
      <ActionDialog task={task} close={() => setTask(null)} />
    </Stack>
  )
}

const ITEMS = {
  decide: { label: 'Decide', icon: IconGavel },
  undo: { label: 'Undo', icon: IconArrowBackUp },
  'take back': { label: 'Take back', icon: IconArrowBackUp },
}

function ActionTable({ rows, role, act }: { rows: readonly Action[]; role: Parameters<typeof choices>[1]; act: (t: Task) => void }) {
  return (
    <Table.ScrollContainer minWidth={760}>
      <Table highlightOnHover>
        <Table.Thead>
          <Table.Tr>
            <Table.Th>State</Table.Th>
            <Table.Th w="45%">What</Table.Th>
            <Table.Th>Host</Table.Th>
            <Table.Th>How long</Table.Th>
            {mayWork(role) && <Table.Th w={40} aria-label="Actions" />}
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {rows.map((a) => {
            const { label, color } = STATE[a.state]
            const can = choices(a, role)
            return (
              <Table.Tr key={String(a.id)}>
                <Table.Td>
                  <Badge variant="light" miw="max-content" color={color}>{label}</Badge>
                  <Text size="sm" c="dimmed" title={time(a.changedUnixNanos)}>{ago(a.changedUnixNanos)}</Text>
                </Table.Td>
                <Table.Td>
                  <Text fw={500} style={{ wordBreak: 'break-word' }}>{order(a)}</Text>
                  {a.problem !== '' && <Text size="sm" c="red" style={{ wordBreak: 'break-word' }}>{sentence(a.problem)}</Text>}
                  <Text size="sm" c="dimmed" style={{ whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>{a.reason}</Text>
                  <Text size="sm" c="dimmed" title={time(a.askedUnixNanos)}>Asked for by {asker(a)}, {ago(a.askedUnixNanos)}{after(a)}</Text>
                  {a.alertId !== 0n && <TextLink to="/alerts/$id" params={{ id: String(a.alertId) }} size="sm">The alert</TextLink>}
                </Table.Td>
                <Table.Td><TextLink to="/inventory/$host" params={{ host: a.host }} size="sm" style={{ wordBreak: 'break-all' }}>{a.host}</TextLink></Table.Td>
                <Table.Td>
                  {a.state === ActionState.IN_FORCE ? <Text size="sm">Until {time(a.untilUnixNanos)}</Text> : <Text size="sm" c="dimmed">{a.minutes === 0 ? 'For good' : length(a.minutes)}</Text>}
                </Table.Td>
                {mayWork(role) && (
                  <Table.Td>
                    {can.length > 0 && (
                      <Menu position="bottom-end">
                        <Menu.Target>
                          <ActionIcon variant="subtle" color="gray" aria-label={`Actions for ${order(a)}, ${a.host}`}><IconDotsVertical size={16} aria-hidden /></ActionIcon>
                        </Menu.Target>
                        <Menu.Dropdown>
                          {can.map((c) => {
                            const { label: text, icon: Icon } = ITEMS[c]
                            return <Menu.Item key={c} {...(c !== 'decide' && { color: 'red' })} leftSection={<Icon size={16} aria-hidden />} onClick={() => act({ do: c === 'decide' ? 'decide' : 'end', action: a })}>{text}</Menu.Item>
                          })}
                        </Menu.Dropdown>
                      </Menu>
                    )}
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

/** Who had a hand in it after that. */
function after(a: Action): string {
  const decided = a.decidedBy === '' ? '' : `, ${a.state === ActionState.DECLINED ? 'declined' : 'agreed to'} by ${a.decidedBy}`
  return `${decided}${a.endedBy === '' ? '' : `, ${a.state === ActionState.DROPPED ? 'taken back' : 'undone'} by ${a.endedBy}`}`
}
