// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// Every firewall, router and switch that sends its log or NetFlow, those that
// stopped first, and who sends without having been added.

import { ActionIcon, Alert, Badge, Button, Code, Group, Loader, Menu, Stack, Table, Text, TextInput, Title } from '@mantine/core'
import { useDebouncedValue } from '@mantine/hooks'
import { IconDotsVertical, IconPencil, IconPlus, IconTrash } from '@tabler/icons-react'
import { useInfiniteQuery, useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { DEVICES, DeviceDialog, type Task } from '../components/DeviceDialog'
import { TextLink } from '../components/TextLink'
import { Role } from '../gen/wardeon/v1/access_pb'
import { DeviceState, SyslogTransport, type Device, type UnknownSender } from '../gen/wardeon/v1/device_pb'
import { MAX_NAME } from '../lib/agents'
import { long, MAX_UNKNOWN, sendTo, TRANSPORT } from '../lib/devices'
import { ago, count, searchFor, time } from '../lib/format'
import { call, devices } from '../lib/hub'
import { sessionQuery } from '../queryClient'

const LIMIT = 100
/** At most this many pages are held and drawn. */
const MAX_PAGES = 20

const STATE: Record<DeviceState, { label: string; color: string }> = {
  [DeviceState.UNSPECIFIED]: { label: 'unknown', color: 'gray' },
  [DeviceState.NOT_SEEN]: { label: 'not seen', color: 'gray' },
  [DeviceState.REPORTING]: { label: 'reporting', color: 'teal' },
  [DeviceState.SILENT]: { label: 'silent', color: 'red' },
  [DeviceState.QUIET]: { label: 'quiet', color: 'gray' },
}

export default function Devices() {
  const [typed, setTyped] = useState('')
  const [filter] = useDebouncedValue(typed.trim(), 250)
  const [task, setTask] = useState<Task | null>(null)
  const mayChange = useQuery(sessionQuery).data?.session?.role === Role.ADMIN
  const list = useInfiniteQuery({
    queryKey: [...DEVICES, filter],
    queryFn: ({ signal, pageParam }) => call(() => devices.listDevices({ limit: LIMIT, offset: pageParam, filter }, { signal, timeoutMs: 10_000 })),
    initialPageParam: 0,
    getNextPageParam: (last, pages) => {
      const held = pages.reduce((n, p) => n + p.devices.length, 0)
      return held >= last.total || last.devices.length === 0 || pages.length >= MAX_PAGES ? undefined : held
    },
    // Not while someone reads further pages: each would be asked for again.
    refetchInterval: (q) => ((q.state.data?.pages.length ?? 0) > 1 ? false : 30_000),
    placeholderData: (before) => before,
  })
  const last = list.data?.pages.at(-1)
  const where = last === undefined ? '' : sendTo(last)
  const listening = last !== undefined && (last.listen !== '' || last.listenTls !== '' || last.listenNetflow !== '')
  const unknown = last?.unknown.filter((s) => s.address.includes(filter.toLowerCase())) ?? []

  return (
    <Stack gap="lg">
      <Group justify="space-between">
        <Title order={1}>Devices</Title>
        <Group gap="xs">
          {list.isFetching && <Loader size="xs" aria-label="Refreshing" />}
          {mayChange && <Button leftSection={<IconPlus size={16} aria-hidden />} onClick={() => setTask({ do: 'add' })}>Add a device</Button>}
        </Group>
      </Group>
      {last !== undefined && !listening && (
        <Alert color="yellow" title="The hub does not listen for devices">
          {mayChange ? <>Nothing they send arrives. Put <Code>WARDEON_HUB_SYSLOG=0.0.0.0:514</Code> in <Code>/etc/wardeon/hub.env</Code>, restart the hub, and let only the network of your devices reach that port. <Code>WARDEON_HUB_NETFLOW=0.0.0.0:2055</Code> does the same for NetFlow.</> : 'Nothing they send arrives. An administrator can turn it on in the settings file of the hub.'}
        </Alert>
      )}
      {last !== undefined && listening && where === '' && (
        <Alert color="yellow" title="Only programs on the hub's own computer can send to it">It listens for devices on {[last.listen, last.listenTls, last.listenNetflow].filter((l) => l !== '').join(', ')}. For others to reach it, {mayChange ? <>put <Code>{last.listen === '' && last.listenTls === '' ? 'WARDEON_HUB_NETFLOW=0.0.0.0:2055' : 'WARDEON_HUB_SYSLOG=0.0.0.0:514'}</Code> in <Code>/etc/wardeon/hub.env</Code>, restart the hub, and let only the network of your devices reach that port.{last.listenNetflow !== '' && (last.listen !== '' || last.listenTls !== '') && <> <Code>WARDEON_HUB_NETFLOW=0.0.0.0:2055</Code> does the same for NetFlow.</>}</> : 'an administrator can change that in the settings file of the hub.'}</Alert>
      )}
      {last !== undefined && last.unreadable > 0 && (
        <Alert color="yellow" title={`${count(last.unreadable, 'device')} cannot be used`}>This version of Wardeon cannot read them, so what they send is thrown away. They are kept for a newer one.</Alert>
      )}
      {last !== undefined && last.overrun > 0n && (
        <Alert color="yellow" title="Lines were lost before the hub could read them">{count(last.overrun, 'line')} over UDP since the hub started, and nobody knows whose. {last.listenNetflow !== '' && 'A packet of NetFlow counts as a line here. '}{last.listen !== '' && 'Have busy devices send their log over TCP, which waits.'}</Alert>
      )}
      <TextInput label="Filter" placeholder="Part of a name or an address" maxLength={MAX_NAME} value={typed} onChange={(e) => setTyped(e.currentTarget.value)} />
      {list.isPending ? (
        <Group gap="xs"><Loader size="xs" /><Text>Loading devices…</Text></Group>
      ) : list.isError ? (
        <Alert color="red" title="Devices could not be loaded">{list.error.message}</Alert>
      ) : last === undefined || last.total === 0 ? (
        filter === '' ? (
          <Alert color="gray" title="No devices yet">
            {!mayChange ? 'An administrator can add what cannot run an agent, such as a firewall or a switch.' : where === '' ? 'Add one for each firewall, router or switch that is to send its log here.' : `Have a firewall, a router or a switch send to this hub: ${where}. Whoever sends is shown here, to be added.${last?.listen === '' && last.listenNetflow === '' ? '' : ` What comes over UDP${last?.listenNetflow === '' ? '' : ', as NetFlow does,'} can be lost, and anybody can send it in the name of a device.`}`}
          </Alert>
        ) : (
          <Alert color="gray" title="No devices match">Try part of a name or an address, or clear the filter.</Alert>
        )
      ) : (
        <>
          <Text size="sm" c="dimmed">{count(last.total, 'device')}. {where !== '' && `Devices send ${where}. `}Lines are counted from when the hub started.{last.listenNetflow !== '' && ' Each connection in NetFlow counts as a line.'}</Text>
          <DeviceTable devices={list.data.pages.flatMap((p) => p.devices)} listening={listening} act={mayChange ? setTask : undefined} />
          {list.hasNextPage && (
            <Group>
              <Button variant="default" loading={list.isFetchingNextPage} onClick={() => void list.fetchNextPage()}>Show more devices</Button>
            </Group>
          )}
        </>
      )}
      {!list.isError && last !== undefined && unknown.length > 0 && (
        <Stack gap="xs">
          <Title order={2} size="h4">Unknown senders</Title>
          <Text size="sm" c="dimmed">
            {count(last.unknownLines, 'time')} since the hub started, somebody who is no device of yours sent a line or connected. The hub throws that away. {filter !== '' ? `${unknown.length} of the latest ${last.unknown.length} addresses match. ` : last.unknown.length >= MAX_UNKNOWN && `The latest ${MAX_UNKNOWN} addresses are shown. `}
            {mayChange ? 'Add those you know. One that nobody knows is somebody trying the port.' : 'One that nobody knows is somebody trying the port.'}
          </Text>
          <SenderTable senders={unknown} act={mayChange ? setTask : undefined} />
        </Stack>
      )}
      <DeviceDialog task={task} where={where} close={() => setTask(null)} />
    </Stack>
  )
}

function DeviceTable({ devices: rows, listening, act }: { devices: readonly Device[]; listening: boolean; act: ((t: Task) => void) | undefined }) {
  return (
    <Table.ScrollContainer minWidth={760}>
      <Table highlightOnHover>
        <Table.Thead>
          <Table.Tr>
            <Table.Th>State</Table.Th>
            <Table.Th w="40%">Device</Table.Th>
            <Table.Th>Last sent</Table.Th>
            <Table.Th>Lines sent</Table.Th>
            <Table.Th>Sent over</Table.Th>
            {act && <Table.Th w={40} aria-label="Actions" />}
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {rows.map(({ settings: d, ...is }) => d && (
            <Table.Tr key={d.name}>
              <Table.Td><Badge variant="light" miw="max-content" color={STATE[is.state].color}>{STATE[is.state].label}</Badge></Table.Td>
              <Table.Td>
                <TextLink to="/search" search={{ q: searchFor('agent.name', d.name) }} fw={500} style={{ wordBreak: 'break-all' }}>{d.name}</TextLink>
                <Text size="sm" ff="monospace" style={{ wordBreak: 'break-word' }}>{d.from.join(', ')}</Text>
                {is.kind !== '' && <Text size="sm" c="dimmed">{is.kind}</Text>}
                {d.relay && <Text size="sm" c="dimmed">It passes on the lines of others.</Text>}
                {is.state === DeviceState.SILENT && listening && <Text size="sm" c="red">It is off or cut off from the hub, or somebody turned its log off.</Text>}
                {is.state === DeviceState.QUIET && <Text size="sm" c="dimmed">It has sent nothing{is.over.length > 1 && is.over.includes(SyslogTransport.NETFLOW) && ' of its log'} for more than 10 minutes.</Text>}
                {is.lost > 0n && <Text size="sm" c="red">{count(is.lost, 'line')} lost, since the hub could not keep up.</Text>}
              </Table.Td>
              <Table.Td>
                {is.lastSeenUnixNanos === 0n ? <Text size="sm" c="dimmed">{is.state === DeviceState.SILENT ? 'not since the hub started' : 'not yet'}</Text> : <Text size="sm" title={time(is.lastSeenUnixNanos)}>{ago(is.lastSeenUnixNanos)}</Text>}
                {listening && <Text size="sm" c="dimmed">{d.silentAfterMinutes === 0 ? 'no alert when it stops' : `alert after ${long(d.silentAfterMinutes)}`}</Text>}
              </Table.Td>
              <Table.Td><Text size="sm">{is.lines.toLocaleString()}</Text></Table.Td>
              <Table.Td><Text size="sm">{is.over.length === 0 ? '—' : is.over.map((t) => TRANSPORT[t]).join(', ')}</Text></Table.Td>
              {act && (
                <Table.Td>
                  <Menu position="bottom-end">
                    <Menu.Target>
                      <ActionIcon variant="subtle" color="gray" aria-label={`Actions for ${d.name}`}><IconDotsVertical size={16} aria-hidden /></ActionIcon>
                    </Menu.Target>
                    <Menu.Dropdown>
                      <Menu.Item leftSection={<IconPencil size={16} aria-hidden />} onClick={() => act({ do: 'change', device: d })}>Change</Menu.Item>
                      <Menu.Item color="red" leftSection={<IconTrash size={16} aria-hidden />} onClick={() => act({ do: 'remove', device: d })}>Remove</Menu.Item>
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

function SenderTable({ senders, act }: { senders: readonly UnknownSender[]; act: ((t: Task) => void) | undefined }) {
  return (
    <Table.ScrollContainer minWidth={760}>
      <Table highlightOnHover>
        <Table.Thead>
          <Table.Tr>
            <Table.Th>Address</Table.Th>
            <Table.Th w="50%">Start of its first line</Table.Th>
            <Table.Th>Last time</Table.Th>
            <Table.Th>How often</Table.Th>
            {act && <Table.Th w={40} aria-label="Actions" />}
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {senders.map((s) => (
            <Table.Tr key={s.address}>
              <Table.Td><Text size="sm" ff="monospace" style={{ whiteSpace: 'nowrap' }}>{s.address}</Text></Table.Td>
              <Table.Td>
                {s.line === '' ? <Text size="sm" c="dimmed">A connection, which the hub closed before reading anything.</Text> : <Text size="sm" ff="monospace" style={{ wordBreak: 'break-all' }}>{s.line}</Text>}
                {s.kind !== '' && <Text size="sm" c="dimmed">{s.kind}</Text>}
              </Table.Td>
              <Table.Td><Text size="sm" title={time(s.lastSeenUnixNanos)}>{ago(s.lastSeenUnixNanos)}, over {TRANSPORT[s.over]}</Text></Table.Td>
              <Table.Td><Text size="sm">{s.lines.toLocaleString()}</Text></Table.Td>
              {act && (
                <Table.Td>
                  <Menu position="bottom-end">
                    <Menu.Target>
                      <ActionIcon variant="subtle" color="gray" aria-label={`Actions for ${s.address}`}><IconDotsVertical size={16} aria-hidden /></ActionIcon>
                    </Menu.Target>
                    <Menu.Dropdown>
                      <Menu.Item leftSection={<IconPlus size={16} aria-hidden />} onClick={() => act({ do: 'add', sender: s })}>Add as a device</Menu.Item>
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
