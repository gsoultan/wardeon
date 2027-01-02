// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// Which dashboards are sent to whom and when, and how each of them is doing.

import { ActionIcon, Alert, Badge, Button, Group, Loader, Menu, Stack, Table, Text, Title } from '@mantine/core'
import { notifications } from '@mantine/notifications'
import { Code as Status } from '@connectrpc/connect'
import { IconDotsVertical, IconPencil, IconPlayerPause, IconPlayerPlay, IconPlus, IconSend, IconTrash } from '@tabler/icons-react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { ReportDialog, useChange, type Task } from '../components/ReportDialog'
import { TextLink } from '../components/TextLink'
import { Role } from '../gen/wardeon/v1/access_pb'
import type { Report, ReportStatus } from '../gen/wardeon/v1/report_pb'
import { nextTry } from '../lib/channels'
import { ago, count, sentence, time } from '../lib/format'
import { call, reports } from '../lib/hub'
import { MAX_REPORTS, REPORTS, state, when } from '../lib/reports'
import { sessionQuery } from '../queryClient'

/** Twenty panels are counted first, and then a mail has a minute to be taken. */
const SEND_MS = 200_000

export default function Reports() {
  const role = useQuery(sessionQuery).data?.session?.role

  return role === Role.ADMIN ? <All /> : (
    <Stack gap="lg">
      <Title order={1}>Reports</Title>
      <Alert color="gray" title="Only an administrator sees this">Which dashboards are sent, and where, is set by an administrator of this hub.</Alert>
    </Stack>
  )
}

function All() {
  const [task, setTask] = useState<Task | null>(null)
  const client = useQueryClient()
  const list = useQuery({
    queryKey: REPORTS,
    queryFn: ({ signal }) => call(() => reports.listReports({}, { signal, timeoutMs: 10_000 })),
    refetchInterval: 30_000,
  })
  const turn = useChange((r: Report) => reports.saveReport({ report: { ...r, enabled: !r.enabled } }, { timeoutMs: 10_000 }))
  const send = useMutation({
    mutationFn: ({ id }: Report) => call(() => reports.sendReport({ id }, { timeoutMs: SEND_MS }), [Status.FailedPrecondition, Status.NotFound, Status.ResourceExhausted]),
    onSuccess: (_, r) => notifications.show({ title: 'The report was sent', message: `${r.name} is of the time up to now. ${r.enabled ? 'The next one comes as planned.' : 'It is off, so no other one comes.'}` }),
    onSettled: () => client.invalidateQueries({ queryKey: REPORTS }),
  })
  const rows = list.data?.reports ?? []

  return (
    <Stack gap="lg">
      <Group justify="space-between">
        <Title order={1}>Reports</Title>
        <Group gap="xs">
          {list.isFetching && <Loader size="xs" aria-label="Refreshing" />}
          <Button leftSection={<IconPlus size={16} aria-hidden />} disabled={rows.length >= MAX_REPORTS} onClick={() => setTask({ do: 'add' })}>Add a report</Button>
        </Group>
      </Group>
      {turn.isError && <Alert color="red" title={`${turn.variables.name} is not changed`} role="alert">{turn.error.message}</Alert>}
      {send.isError && <Alert color="red" title={`${send.variables.name} could not be sent`} role="alert" withCloseButton closeButtonLabel="Close" onClose={send.reset}>{send.error.message}</Alert>}
      {list.data !== undefined && list.data.unreadable > 0 && (
        <Alert color="yellow" title={`${count(list.data.unreadable, 'report')} cannot be used`}>This version of Wardeon cannot read them, so they are not sent. They are kept for a newer one.</Alert>
      )}
      {list.isPending ? (
        <Group gap="xs"><Loader size="xs" /><Text>Loading reports…</Text></Group>
      ) : list.isError ? (
        <Alert color="red" title="Reports could not be loaded">{list.error.message}</Alert>
      ) : rows.length === 0 ? (
        <Alert color="gray" title="No dashboard is sent">Whoever wants to see one signs in and opens it. Add a report, and it is sent every day, week or month by email, to a Telegram chat or to a webhook.</Alert>
      ) : (
        <>
          <Text size="sm" c="dimmed">{count(rows.length, 'report')}. Each is a dashboard as it was in the day, the week or the month before it is sent. One that is due while the hub is off is sent once it is back.</Text>
          <ReportTable rows={rows} act={setTask} turn={turn.mutate} send={send.mutate} sending={send.isPending ? send.variables.id : undefined} />
        </>
      )}
      <ReportDialog task={task} close={() => setTask(null)} />
    </Stack>
  )
}

interface TableProps {
  rows: readonly ReportStatus[]
  act: (t: Task) => void
  turn: (r: Report) => void
  send: (r: Report) => void
  /** The report that is on its way. */
  sending: bigint | undefined
}

function ReportTable({ rows, act, turn, send, sending }: TableProps) {
  return (
    <Table.ScrollContainer minWidth={760}>
      <Table highlightOnHover>
        <Table.Thead>
          <Table.Tr>
            <Table.Th>State</Table.Th>
            <Table.Th w="55%">Report</Table.Th>
            <Table.Th>Next</Table.Th>
            <Table.Th>Last sent</Table.Th>
            <Table.Th w={40} aria-label="Actions" />
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {rows.map((s) => {
            const r = s.report
            if (r === undefined) return null
            const { label, color } = state(s)
            return (
              <Table.Tr key={String(r.id)}>
                <Table.Td><Badge variant="light" miw="max-content" color={color}>{label}</Badge></Table.Td>
                <Table.Td>
                  <Text fw={500} style={{ wordBreak: 'break-word' }}>{r.name}</Text>
                  <Text size="sm" style={{ wordBreak: 'break-word' }}>
                    {s.dashboard === '' ? 'A dashboard that is gone' : <TextLink to="/dashboards/$id" params={{ id: r.dashboardId }} size="sm">{s.dashboard}</TextLink>}, sent through {s.channel === '' ? 'a channel that is gone' : s.channel}
                  </Text>
                  <Text size="sm" c="dimmed">{sentence(when(r))}</Text>
                  {r.enabled && s.problem !== '' && <Text size="sm" c="red" style={{ wordBreak: 'break-word' }}>{sentence(s.problem)} {nextTry(s.retryUnixNanos)}</Text>}
                  {sending === r.id && <Group gap="xs" role="status"><Loader size="xs" /><Text size="sm">Counting and sending…</Text></Group>}
                  <Text size="sm" c="dimmed" title={time(r.changedUnixNanos)}>Set up by {r.changedBy}, {ago(r.changedUnixNanos)}</Text>
                </Table.Td>
                <Table.Td>{s.nextUnixNanos === 0n ? <Text size="sm" c="dimmed">never</Text> : <Text size="sm">{time(s.nextUnixNanos)}</Text>}</Table.Td>
                <Table.Td>{s.sentUnixNanos === 0n ? <Text size="sm" c="dimmed">none yet</Text> : <Text size="sm" title={time(s.sentUnixNanos)}>{ago(s.sentUnixNanos)}</Text>}</Table.Td>
                <Table.Td>
                  <Menu position="bottom-end">
                    <Menu.Target>
                      <ActionIcon variant="subtle" color="gray" aria-label={`Actions for ${r.name}`}><IconDotsVertical size={16} aria-hidden /></ActionIcon>
                    </Menu.Target>
                    <Menu.Dropdown>
                      <Menu.Item leftSection={<IconSend size={16} aria-hidden />} disabled={sending !== undefined} onClick={() => send(r)}>Send it now</Menu.Item>
                      <Menu.Item leftSection={<IconPencil size={16} aria-hidden />} onClick={() => act({ do: 'change', report: r })}>Change</Menu.Item>
                      <Menu.Item leftSection={r.enabled ? <IconPlayerPause size={16} aria-hidden /> : <IconPlayerPlay size={16} aria-hidden />} onClick={() => turn(r)}>{r.enabled ? 'Turn off' : 'Turn on'}</Menu.Item>
                      <Menu.Item color="red" leftSection={<IconTrash size={16} aria-hidden />} onClick={() => act({ do: 'remove', report: r })}>Remove</Menu.Item>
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
