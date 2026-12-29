// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// The files that agents check, as they were created, changed or deleted.

import { ActionIcon, Alert, Badge, Button, Group, Loader, SegmentedControl, Stack, Table, Text, TextInput, Title } from '@mantine/core'
import { useDebouncedValue } from '@mantine/hooks'
import { IconChevronDown, IconChevronRight } from '@tabler/icons-react'
import { useInfiniteQuery } from '@tanstack/react-query'
import { Fragment, useState } from 'react'
import { TextLink } from '../components/TextLink'
import type { Event } from '../gen/wardeon/v1/ingest_pb'
import { searchFor, since, time } from '../lib/format'
import { call, hub } from '../lib/hub'
import { changesQuery, fileChange, MAX_FILTER, type FileChange, type Kind } from '../lib/integrity'
import { useUi } from '../store/ui'

const LIMIT = 100
/** At most this many pages are held and drawn. */
const MAX_PAGES = 20

const KINDS: { value: Kind; label: string }[] = [
  { value: 'all', label: 'All' },
  { value: 'created', label: 'Created' },
  { value: 'changed', label: 'Changed' },
  { value: 'deleted', label: 'Deleted' },
]

const ACTION: Record<string, { label: string; color: string }> = {
  created: { label: 'created', color: 'teal' },
  modified: { label: 'changed', color: 'yellow' },
  'attributes-modified': { label: 'rights changed', color: 'orange' },
  deleted: { label: 'deleted', color: 'red' },
  baseline: { label: 'checks began', color: 'gray' },
  'not-checked': { label: 'left out', color: 'gray' },
}

export default function Files() {
  const range = useUi((s) => s.timeRange)
  const [kind, setKind] = useState<Kind>('all')
  const [typed, setTyped] = useState('')
  const [filter] = useDebouncedValue(typed.trim(), 250)
  const changes = useInfiniteQuery({
    queryKey: ['hub', 'files', range, kind, filter],
    queryFn: ({ signal, pageParam }) => call(() => hub.searchEvents({
      query: changesQuery(kind, filter),
      limit: LIMIT,
      beforeUnixNanos: pageParam,
      afterUnixNanos: since(range),
    }, { signal, timeoutMs: 15_000 })),
    initialPageParam: 0n,
    getNextPageParam: (last, pages) =>
      last.nextBeforeUnixNanos === 0n || pages.length >= MAX_PAGES ? undefined : last.nextBeforeUnixNanos,
    // Not while someone reads older pages: each would be asked for again.
    refetchInterval: (q) => ((q.state.data?.pages.length ?? 0) > 1 ? false : 30_000),
    placeholderData: (before) => before,
  })
  const events = changes.data?.pages.flatMap((p) => p.events) ?? []
  const last = changes.data?.pages.at(-1)

  return (
    <Stack gap="lg">
      <Group justify="space-between">
        <Title order={1}>File integrity</Title>
        <Group gap="xs">
          {changes.isFetching && <Loader size="xs" aria-label="Refreshing" />}
          <SegmentedControl aria-label="Kind of change" size="xs" value={kind} onChange={(v) => setKind(v as Kind)} data={KINDS} />
        </Group>
      </Group>
      <TextInput
        label="Filter"
        placeholder="Start of a path, such as /etc/cron, part of one, or a host"
        maxLength={MAX_FILTER}
        value={typed}
        onChange={(e) => setTyped(e.currentTarget.value)}
      />
      {changes.isPending ? (
        <Group gap="xs"><Loader size="xs" /><Text>Loading changes…</Text></Group>
      ) : changes.isError ? (
        <Alert color="red" title="Changes could not be loaded">{changes.error.message}</Alert>
      ) : (
        <>
          {changes.data.pages.some((p) => p.damagedBlocks > 0n) && (
            <Alert color="red" title="Some stored events could not be read">Part of the hub's disk is damaged, so changes may be missing here. The hub's log says which files.</Alert>
          )}
          {events.length === 0 && !last?.outOfTime ? (
            filter === '' && kind === 'all' ? (
              <Alert color="gray" title="No file changed in this time range">
                Agents watch the settings, programs, schedules and SSH keys of their hosts, and what changes appears here. WARDEON_AGENT_INTEGRITY_PATHS on a host sets what is watched there.
              </Alert>
            ) : (
              <Alert color="gray" title="No changes match">Try a longer time range, or clear the filter.</Alert>
            )
          ) : (
            <ChangeTable events={events} />
          )}
          {changes.hasNextPage && (
            <Group>
              <Button variant="default" loading={changes.isFetchingNextPage} onClick={() => void changes.fetchNextPage()}>
                {last?.outOfTime ? 'Keep looking further back' : 'Show older changes'}
              </Button>
            </Group>
          )}
        </>
      )}
    </Stack>
  )
}

function ChangeTable({ events }: { events: readonly Event[] }) {
  const [open, setOpen] = useState<bigint | null>(null)

  return (
    <Table.ScrollContainer minWidth={760}>
      <Table highlightOnHover>
        <Table.Thead>
          <Table.Tr>
            <Table.Th w={40} aria-label="Before and after" />
            <Table.Th>Time</Table.Th>
            <Table.Th>Change</Table.Th>
            <Table.Th w="60%">File</Table.Th>
            <Table.Th>Host</Table.Th>
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {events.map((e) => {
            const shown = open === e.id
            const change = fileChange(e)
            const action = ACTION[change.action] ?? { label: 'unknown', color: 'gray' }
            return (
              <Fragment key={String(e.id)}>
                <Table.Tr>
                  <Table.Td>
                    {change.path !== '' && (
                      <ActionIcon
                        variant="subtle"
                        color="gray"
                        aria-expanded={shown}
                        aria-label={shown ? 'Hide before and after' : 'Show before and after'}
                        onClick={() => setOpen(shown ? null : e.id)}
                      >
                        {shown ? <IconChevronDown size={16} aria-hidden /> : <IconChevronRight size={16} aria-hidden />}
                      </ActionIcon>
                    )}
                  </Table.Td>
                  <Table.Td><Text size="sm" ff="monospace" style={{ whiteSpace: 'nowrap' }}>{time(e.timeUnixNanos)}</Text></Table.Td>
                  <Table.Td><Badge variant="light" miw="max-content" color={action.color}>{action.label}</Badge></Table.Td>
                  <Table.Td>
                    {change.path === '' ? <Text size="sm" style={{ wordBreak: 'break-word' }}>{e.message}</Text> : <What change={change} />}
                  </Table.Td>
                  <Table.Td><Text size="sm" truncate maw={180} title={change.host}>{change.host}</Text></Table.Td>
                </Table.Tr>
                {shown && (
                  <Table.Tr>
                    <Table.Td />
                    <Table.Td colSpan={4}><BeforeAndAfter change={change} /></Table.Td>
                  </Table.Tr>
                )}
              </Fragment>
            )
          })}
        </Table.Tbody>
      </Table>
    </Table.ScrollContainer>
  )
}

/** The file, and in one line what about it is different. */
function What({ change }: { change: FileChange }) {
  const different = change.differences.filter((d) => d.changed && d.what !== 'SHA-256')
  return (
    <>
      <Text size="sm" ff="monospace" style={{ wordBreak: 'break-all' }}>{change.path}</Text>
      {different.map((d) => (
        <Text key={d.what} size="sm" c="dimmed">{d.what}: {d.before} → {d.now}</Text>
      ))}
    </>
  )
}

function BeforeAndAfter({ change }: { change: FileChange }) {
  return (
    <>
      <Table withRowBorders={false} verticalSpacing={4} layout="fixed">
        <Table.Thead>
          <Table.Tr>
            <Table.Th w={120} aria-label="What" />
            <Table.Th>Before</Table.Th>
            <Table.Th>After</Table.Th>
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {change.differences.map((d) => (
            <Table.Tr key={d.what}>
              <Table.Th scope="row"><Text size="sm" c="dimmed">{d.what}</Text></Table.Th>
              <Table.Td><Text size="sm" ff="monospace" style={{ wordBreak: 'break-all' }}>{d.before === '' ? '—' : d.before}</Text></Table.Td>
              <Table.Td><Text size="sm" ff="monospace" fw={d.changed ? 700 : undefined} style={{ wordBreak: 'break-all' }}>{d.now === '' ? '—' : d.now}</Text></Table.Td>
            </Table.Tr>
          ))}
        </Table.Tbody>
      </Table>
      <TextLink to="/search" search={{ q: searchFor('file.path', change.path) }} size="sm">Every event about this file</TextLink>
    </>
  )
}
