// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// What is installed, listens, runs, can sign in or is in a container, on one
// host or on all.
// Hosts tell it, and an attacker may control one, so it is rendered as text
// only.

import { Code as Status } from '@connectrpc/connect'
import { ActionIcon, Alert, Badge, Button, Group, Loader, Menu, Stack, Table, Text } from '@mantine/core'
import { IconDotsVertical } from '@tabler/icons-react'
import { useInfiniteQuery } from '@tanstack/react-query'
import type { ReactNode } from 'react'
import { PasswordState, type InventoryItem } from '../gen/wardeon/v1/inventory_pb'
import { ago, count, time } from '../lib/format'
import { call, inventory } from '../lib/hub'
import { DOES, LISTS, ofHost, PASSWORD, reach, since, type List } from '../lib/inventory'
import { TextLink } from './TextLink'

const LIMIT = 100
/** At most this many pages are held and drawn. */
const MAX_PAGES = 20

/** What the hub knows of hosts is under this key. */
export const INVENTORY = ['inventory'] as const

/** What is done about an item: what it is called, and to what. */
type Act = (i: InventoryItem) => { label: string; icon: ReactNode; name: string; run: () => void } | undefined

interface Props {
  list: List
  /** Only what is on this host. */
  host?: string
  filter: string
  /** What can be done about one, if anything. */
  act?: Act
  /** What is said after how many there are. */
  children?: ReactNode
  /** What is said if there is none. */
  none: string
}

/** One list with its states. Give it a `key` of its `list`: what is shown while another is loaded is not of that kind. */
export function InventoryList({ list, host = '', filter, act, children, none }: Props) {
  const { part, one, many } = LISTS[list]
  const found = useInfiniteQuery({
    queryKey: [...INVENTORY, list, host, filter],
    queryFn: ({ signal, pageParam }) => call(() => inventory.searchInventory({ part, host, filter, limit: LIMIT, offset: pageParam }, { signal, timeoutMs: 10_000 }), [Status.InvalidArgument]),
    initialPageParam: 0,
    getNextPageParam: (last, pages) => {
      const held = pages.reduce((n, p) => n + p.items.length, 0)
      return held >= last.total || last.items.length === 0 || pages.length >= MAX_PAGES ? undefined : held
    },
    // No agent looks more often, and not while someone reads further pages:
    // each would be asked for again.
    refetchInterval: (q) => ((q.state.data?.pages.length ?? 0) > 1 ? false : 60_000),
    placeholderData: (before) => before,
  })
  const last = found.data?.pages.at(-1)

  if (found.isPending) return <Group gap="xs"><Loader size="xs" /><Text>Loading {many}…</Text></Group>
  if (found.isError) return <Alert color="red" title={`The ${many} could not be loaded`}>{found.error.message}</Alert>
  return (
    <Stack gap="lg">
      {last?.partial && <Alert color="yellow" title="Not every host was looked at">The hub stopped after a few seconds, so there may be more. The page of a host shows all that is on it.</Alert>}
      {last === undefined || last.total === 0 ? (
        filter !== '' ? (
          <Alert color="gray" title={`No ${many} match`}>Try part of a name, or clear the filter.</Alert>
        ) : (
          <Alert color="gray" title={`No ${many} yet`}>{none}</Alert>
        )
      ) : (
        <>
          <Text size="sm" c="dimmed">{count(last.total, one, many)}. {children}</Text>
          <Items list={list} items={found.data.pages.flatMap((p) => p.items)} everywhere={host === ''} act={act} />
          {found.hasNextPage && (
            <Group>
              <Button variant="default" loading={found.isFetchingNextPage} onClick={() => void found.fetchNextPage()}>Show more {many}</Button>
            </Group>
          )}
        </>
      )}
    </Stack>
  )
}

interface Column {
  head: string
  w?: string
  cell: (i: InventoryItem) => ReactNode
}

/** Text of a host, which breaks anywhere rather than widen the table. */
function Machine({ children }: { children: string }) {
  return <Text size="sm" ff="monospace" style={{ wordBreak: 'break-all' }}>{children === '' ? '—' : children}</Text>
}

/** What a thing is called, which may be a sentence on Windows. On the page of a host it leads to all others like it. */
function Name({ list, name, text = name, everywhere }: { list: List; name: string; text?: string; everywhere: boolean }) {
  const all = { fw: 500, style: { wordBreak: 'break-word' } } as const
  return everywhere ? <Text {...all}>{text}</Text> : <TextLink to="/inventory" search={{ show: list, q: name }} {...all}>{text}</TextLink>
}

function When({ nanos }: { nanos: bigint }) {
  return nanos === 0n ? <Text size="sm" c="dimmed">—</Text> : <Text size="sm" title={time(nanos)}>{ago(nanos)}</Text>
}

function columns(list: List, everywhere: boolean): Column[] {
  switch (list) {
    case 'packages':
      return [
        { head: 'Package', w: '35%', cell: ({ package: p }) => p && <><Name list={list} name={p.name} everywhere={everywhere} />{p.vendor !== '' && <Text size="sm" c="dimmed" style={{ wordBreak: 'break-word' }}>{p.vendor}</Text>}{p.user !== '' && <Text size="sm" c="dimmed" style={{ wordBreak: 'break-word' }}>Only for {p.user}</Text>}</> },
        { head: 'Version', w: '25%', cell: ({ package: p }) => p && <Machine>{p.version}</Machine> },
        { head: 'Made for', cell: ({ package: p }) => p && <Text size="sm">{[p.architecture, p.format].filter((t) => t !== '').join(', ')}</Text> },
        { head: 'Installed', cell: ({ package: p }) => p && <When nanos={p.installedUnixNanos} /> },
      ]
    case 'ports':
      return [
        { head: 'Port', cell: ({ port: p }) => p && <Name list={list} name={String(p.port)} text={`${p.port}/${p.transport}`} everywhere={everywhere} /> },
        { head: 'Open', w: '35%', cell: ({ port: p }) => p && <><Machine>{p.address}</Machine><Text size="sm" c="dimmed">{reach(p.address)}</Text></> },
        { head: 'Opened by', cell: ({ port: p }) => p && <Text size="sm" style={{ wordBreak: 'break-all' }}>{p.user}</Text> },
        { head: 'Program', cell: ({ port: p }) => p && <Machine>{p.process}</Machine> },
      ]
    case 'processes':
      return [
        { head: 'Process', w: '55%', cell: ({ process: p }) => p && <><Name list={list} name={p.name} everywhere={everywhere} />{p.command !== '' && <Text size="sm" ff="monospace" lineClamp={2} title={p.command} style={{ wordBreak: 'break-all' }}>{p.command}</Text>}</> },
        { head: 'Runs as', cell: ({ process: p }) => p && <Text size="sm" style={{ wordBreak: 'break-all' }}>{p.user}</Text> },
        { head: 'PID', cell: ({ process: p }) => p && <Machine>{String(p.pid)}</Machine> },
        { head: 'Started', cell: ({ process: p }) => p && <When nanos={p.startedUnixNanos} /> },
      ]
    case 'accounts':
      return [
        {
          head: 'Account',
          w: '30%',
          cell: ({ account: a }) => a && (
            <>
              <Name list={list} name={a.name} everywhere={everywhere} />
              {a.fullName !== '' && <Text size="sm" c="dimmed" style={{ wordBreak: 'break-word' }}>{a.fullName}</Text>}
              {a.administrator && <div><Badge variant="light" miw="max-content" color="orange">administrator</Badge></div>}
            </>
          ),
        },
        { head: 'ID', cell: ({ account: a }) => a && <Machine>{a.id}</Machine> },
        { head: 'Groups', w: '25%', cell: ({ account: a }) => a && <Text size="sm" style={{ wordBreak: 'break-word' }}>{a.groups.length === 0 ? '—' : a.groups.join(', ')}</Text> },
        { head: 'Shell', cell: ({ account: a }) => a && <><Machine>{a.shell}</Machine><Text size="sm" c="dimmed">{a.canSignIn ? 'can sign in' : 'cannot sign in'}</Text></> },
        { head: 'Password', cell: ({ account: a }) => a && <Text size="sm" {...(a.password === PasswordState.NONE && { c: 'red' })}>{PASSWORD[a.password]}</Text> },
      ]
    case 'containers':
      return [
        {
          head: 'Container',
          w: '25%',
          cell: ({ container: c }) => c && (
            <>
              <Name list={list} name={c.name} everywhere={everywhere} />
              <Text size="sm" c="dimmed" style={{ wordBreak: 'break-all' }}>{c.image}</Text>
              {c.privileged && <div><Badge variant="light" miw="max-content" color="orange">privileged</Badge></div>}
            </>
          ),
        },
        { head: 'State', cell: ({ container: c }) => c && <><Badge variant="light" miw="max-content" color={DOES[c.state].color}>{DOES[c.state].label}</Badge>{since(c) !== '' && <Text size="sm" c="dimmed">{since(c)}</Text>}</> },
        { head: 'Runs', w: '20%', cell: ({ container: c }) => c && <>{c.command !== '' && <Text size="sm" ff="monospace" lineClamp={2} title={c.command} style={{ wordBreak: 'break-all' }}>{c.command}</Text>}<Text size="sm" c="dimmed" style={{ wordBreak: 'break-all' }}>as {c.user}</Text></> },
        { head: 'Open ports', cell: ({ container: c }) => c && <Machine>{c.ports}</Machine> },
        { head: 'Has of its host', w: '20%', cell: ({ container: c }) => c && (ofHost(c).length === 0 ? <Machine>{''}</Machine> : ofHost(c).map((t) => <Text key={t} size="sm" ff="monospace" lineClamp={2} title={t} style={{ wordBreak: 'break-all' }}>{t}</Text>)) },
      ]
  }
}

function Actions({ does }: { does: ReturnType<Act> }) {
  if (does === undefined) return null
  return (
    <Menu position="bottom-end">
      <Menu.Target>
        <ActionIcon variant="subtle" color="gray" aria-label={`Actions for ${does.name}`}><IconDotsVertical size={16} aria-hidden /></ActionIcon>
      </Menu.Target>
      <Menu.Dropdown>
        <Menu.Item color="red" leftSection={does.icon} onClick={does.run}>{does.label}</Menu.Item>
      </Menu.Dropdown>
    </Menu>
  )
}

function Items({ list, items, everywhere, act }: { list: List; items: readonly InventoryItem[]; everywhere: boolean; act: Act | undefined }) {
  const all = columns(list, everywhere)

  return (
    <Table.ScrollContainer minWidth={760}>
      <Table highlightOnHover>
        <Table.Thead>
          <Table.Tr>
            {all.map((c) => <Table.Th key={c.head} {...(c.w !== undefined && { w: c.w })}>{c.head}</Table.Th>)}
            {everywhere && <Table.Th>Host</Table.Th>}
            {act && <Table.Th w={40} aria-label="Actions" />}
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {items.map((i, n) => (
            <Table.Tr key={n}>
              {all.map((c) => <Table.Td key={c.head}>{c.cell(i)}</Table.Td>)}
              {everywhere && <Table.Td><TextLink to="/inventory/$host" params={{ host: i.host }} search={{ show: list }} size="sm" style={{ wordBreak: 'break-all' }}>{i.host}</TextLink></Table.Td>}
              {act && <Table.Td><Actions does={act(i)} /></Table.Td>}
            </Table.Tr>
          ))}
        </Table.Tbody>
      </Table>
    </Table.ScrollContainer>
  )
}
