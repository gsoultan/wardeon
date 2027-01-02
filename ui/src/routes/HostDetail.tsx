// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// One host: what it is, how it is connected, and what is installed, listens,
// runs, can sign in and is in a container there.

import { Alert, Badge, Breadcrumbs, Button, Card, Group, Loader, SegmentedControl, SimpleGrid, Stack, Table, Text, TextInput, Title } from '@mantine/core'
import { notifications } from '@mantine/notifications'
import { IconLock, IconPlayerStop, IconRefresh, IconShieldBolt } from '@tabler/icons-react'
import { useIsFetching, useMutation, useQuery } from '@tanstack/react-query'
import { useNavigate, useParams, useSearch } from '@tanstack/react-router'
import { useState, type ReactNode } from 'react'
import { ActionDialog, type Task } from '../components/ActionDialog'
import { INVENTORY, InventoryList } from '../components/InventoryList'
import { TextLink } from '../components/TextLink'
import { AgentState } from '../gen/wardeon/v1/access_pb'
import type { GetHostResponse, Host, InventoryItem, Network, System } from '../gen/wardeon/v1/inventory_pb'
import { ActionKind } from '../gen/wardeon/v1/response_pb'
import { STATE } from '../lib/agents'
import { checkedQuery, standing as setUp } from '../lib/configuration'
import { ago, bytes, count, time } from '../lib/format'
import { call, inventory } from '../lib/hub'
import { changesOn, choice, LIST_NAMES, LISTS, machine, MAX_FILTER, notable, size, type List } from '../lib/inventory'
import { canAsk, firstKind, respondersQuery } from '../lib/responses'
import { useTyped } from '../lib/useTyped'
import { hostQuery, standing, statusQuery } from '../lib/vulnerabilities'
import { mayWork } from '../lib/work'
import { sessionQuery } from '../queryClient'

export default function HostDetail() {
  const { host: name } = useParams({ from: '/inventory/$host' })
  const host = useQuery({
    queryKey: [...INVENTORY, 'host', name],
    queryFn: ({ signal }) => call(() => inventory.getHost({ name }, { signal, timeoutMs: 10_000 })),
    refetchInterval: 60_000,
  })

  return (
    <Stack gap="lg">
      <Breadcrumbs>
        <TextLink to="/inventory" size="sm">Inventory</TextLink>
        <Text size="sm" c="dimmed">Details</Text>
      </Breadcrumbs>
      {host.isPending ? (
        <Group gap="xs"><Loader size="xs" /><Text>Loading the host…</Text></Group>
      ) : host.isError ? (
        <Alert color="red" title="The host could not be loaded">{host.error.message}</Alert>
      ) : host.data.host === undefined ? (
        <Alert color="gray" title="No such host">Its agent may have been removed since, or has not told what is on it yet.</Alert>
      ) : (
        <>
          <Head host={host.data.host} />
          <SimpleGrid cols={{ base: 1, lg: 2 }}>
            {host.data.host.system && <SystemCard s={host.data.host.system} />}
            {host.data.network && <NetworkCard n={host.data.network} />}
          </SimpleGrid>
          <Lists key={name} host={name} lists={host.data.lists} />
        </>
      )}
    </Stack>
  )
}

/** What the host lets whoever is signed in have done there. */
function useAble(host: string): readonly ActionKind[] {
  const works = mayWork(useQuery(sessionQuery).data?.session?.role)
  const all = useQuery({ ...respondersQuery, enabled: works }).data?.responders
  return works ? (all?.find((r) => r.host === host)?.able ?? []) : []
}

function Head({ host: h }: { host: Host }) {
  const works = mayWork(useQuery(sessionQuery).data?.session?.role)
  const able = useAble(h.name)
  const [task, setTask] = useState<Task | null>(null)
  const again = useMutation({
    mutationFn: () => call(() => inventory.refreshHost({ name: h.name }, { timeoutMs: 10_000 })),
    onSuccess: () => notifications.show({ title: 'The agent looks again', message: 'What it finds is shown within two minutes.' }),
  })

  return (
    <Stack gap="xs">
      <Group gap="xs">
        <Badge variant="light" miw="max-content" color={STATE[h.state].color}>{STATE[h.state].label}</Badge>
        {h.system && h.system.startedUnixNanos > 0n && <Text size="sm" c="dimmed" title={time(h.system.startedUnixNanos)}>Started {ago(h.system.startedUnixNanos)}</Text>}
      </Group>
      <Title order={1} style={{ wordBreak: 'break-all' }}>{h.name}</Title>
      {h.state === AgentState.SILENT && <Alert color="yellow" title="Its agent is silent">This is how the host was when the agent last called. Much may have changed since.</Alert>}
      {again.isError && <Alert color="red" title="The agent is not asked" role="alert" withCloseButton closeButtonLabel="Dismiss" onClose={again.reset}>{again.error.message}</Alert>}
      <Group gap="xs">
        {works && h.state !== AgentState.SILENT && <Button variant="default" leftSection={<IconRefresh size={16} aria-hidden />} loading={again.isPending} onClick={() => again.mutate()}>Look again</Button>}
        {canAsk([{ able: [...able] }]) && <Button variant="default" leftSection={<IconShieldBolt size={16} aria-hidden />} onClick={() => setTask({ do: 'start', known: { kind: firstKind([{ host: h.name, able: [...able] }]), hosts: [h.name] } })}>Act on it</Button>}
        <TextLink to="/search" search={{ q: changesOn(h.name) }} size="sm">What changed on it</TextLink>
        <Weak host={h.name} />
        <SetUp host={h.name} />
      </Group>
      <ActionDialog task={task} close={() => setTask(null)} />
    </Stack>
  )
}

/** What is known to be wrong with what is installed on it. Nothing where the hub does not look. */
function Weak({ host: name }: { host: string }) {
  const isOn = useQuery(statusQuery).data?.on ?? false
  const host = useQuery({ ...hostQuery(name), enabled: isOn })
  const h = host.data?.hosts[0]

  if (!isOn) return null
  if (host.isError) return <Text size="sm" c="red">Its vulnerabilities could not be counted</Text>
  if (h === undefined) return null
  return h.total === 0 ? <Text size="sm" c="dimmed">{standing(h)}</Text> : <TextLink to="/vulnerabilities" search={{ host: name }} size="sm">{standing(h)}</TextLink>
}

/** How it does in the checks of how it is set up. Nothing if its agent does not tell. */
function SetUp({ host: name }: { host: string }) {
  const host = useQuery(checkedQuery(name))
  const h = host.data?.hosts[0]

  if (host.isError) return <Text size="sm" c="red">Its checks could not be counted</Text>
  if (h === undefined || h.toldUnixNanos === 0n) return null
  return h.failed === 0 ? <Text size="sm" c="dimmed">{setUp(h)}</Text> : <TextLink to="/configuration" search={{ host: name }} size="sm">{setUp(h)}</TextLink>
}

/** A card of what is known, by name. */
function Facts({ title, children }: { title: string; children: ReactNode }) {
  return (
    <Card withBorder>
      <Title order={2} size="h4">{title}</Title>
      <Table layout="fixed" withRowBorders={false} verticalSpacing={4} mt="xs">
        <Table.Tbody>{children}</Table.Tbody>
      </Table>
    </Card>
  )
}

/** One of them, with a line for each text, which is `mono` if it is one for machines. Nothing if there is none. */
function Fact({ name, texts, mono = false, note = '' }: { name: string; texts: readonly string[]; mono?: boolean; note?: string }) {
  const known = texts.filter((t) => t !== '')
  if (known.length === 0 && note === '') return null
  return (
    <Table.Tr>
      <Table.Th w="36%" scope="row"><Text size="sm" c="dimmed" style={{ wordBreak: 'break-word' }}>{name}</Text></Table.Th>
      <Table.Td>
        {known.map((t, i) => <Text key={i} size="sm" {...(mono && { ff: 'monospace' })} style={{ wordBreak: 'break-word' }}>{t}</Text>)}
        {note !== '' && <Text size="sm" c="red">{note}</Text>}
      </Table.Td>
    </Table.Tr>
  )
}

function SystemCard({ s }: { s: System }) {
  return (
    <Facts title="System">
      <Fact name="Operating system" texts={[s.os]} />
      <Fact name="Kernel" mono texts={[[s.kernel, s.architecture].filter((t) => t !== '').join(', ')]} />
      <Fact name="Machine" texts={[machine(s), size(s)]} />
      <Fact name="Processor" texts={[s.cpu]} />
      <Fact name="Serial number" mono texts={[s.serial]} />
      <Fact name="Disks" texts={s.disks.map((d) => [d.name, bytes(d.bytes), d.model].filter((t) => t !== '').join(', '))} />
    </Facts>
  )
}

function NetworkCard({ n }: { n: Network }) {
  const shown = notable(n.interfaces)
  const more = n.interfaces.length - shown.length

  return (
    <Facts title="Network">
      {shown.map((i) => (
        <Fact key={i.name} name={i.name} mono texts={[...i.addresses, [i.mac, !i.up && 'down'].filter((t) => t !== false && t !== '').join(', ')]} note={i.promiscuous ? 'It takes in what is for others too, as a program does that listens in on the network.' : ''} />
      ))}
      {more > 0 && <Fact name="Others" texts={[`${count(more, 'interface')} without an address`]} />}
      <Fact name="Gateway" mono texts={n.gateways} />
      <Fact name="DNS servers" mono texts={n.dnsServers} />
    </Facts>
  )
}

function Lists({ host, lists }: { host: string; lists: GetHostResponse['lists'] }) {
  const { show = 'packages', q = '' } = useSearch({ from: '/inventory/$host' })
  const navigate = useNavigate()
  const go = (to: List, filter: string) => void navigate({ to: '/inventory/$host', params: { host }, search: choice({ show: to, q: filter }), replace: true, resetScroll: false })
  const [typed, type] = useTyped(q, (text) => go(show, text))
  const busy = useIsFetching({ queryKey: INVENTORY }) > 0
  const { part, every, one, many, placeholder } = LISTS[show]
  const its = lists.find((l) => l.part === part)
  const able = useAble(host)
  const [task, setTask] = useState<Task | null>(null)
  const act = ({ process: p, account: a }: InventoryItem) => {
    if (p) return { label: 'Stop', icon: <IconPlayerStop size={16} aria-hidden />, name: `${p.name} (${p.pid})`, run: () => setTask({ do: 'stop', host, process: p }) }
    return a && { label: 'Lock', icon: <IconLock size={16} aria-hidden />, name: a.name, run: () => setTask({ do: 'start', known: { kind: 'lock', account: a.name, hosts: [host] } }) }
  }
  const acts = (show === 'processes' && able.includes(ActionKind.STOP_PROCESS)) || (show === 'accounts' && able.includes(ActionKind.LOCK_ACCOUNT))

  return (
    <>
      <Group justify="space-between">
        <Title order={2} size="h4">What is on it</Title>
        <Group gap="xs" maw="100%">
          {busy && <Loader size="xs" aria-label="Refreshing" />}
          <SegmentedControl aria-label="What to list" size="xs" maw="100%" style={{ overflowX: 'auto' }} value={show} onChange={(v) => go(v as List, typed)} data={LIST_NAMES.map((value) => ({ value, label: LISTS[value].label }))} />
        </Group>
      </Group>
      <TextInput label="Filter" placeholder={placeholder} maxLength={MAX_FILTER} value={typed} onChange={(e) => type(e.currentTarget.value)} />
      {its && its.leftOut > 0 && <Alert color="yellow" title="Not all of them fit">There are {count(its.leftOut, `more ${one}`, `more ${many}`)} on this host than an agent can tell.</Alert>}
      <InventoryList key={show} list={show} host={host} filter={q} {...(acts && { act })} none={its ? 'There were none when the agent last looked.' : 'The agent has not told the hub of any so far.'}>
        {its && `The agent looks every ${every} and tells the hub what is new, last ${ago(its.toldUnixNanos)}. `}Select a name to find it on every host.
      </InventoryList>
      <ActionDialog task={task} close={() => setTask(null)} />
    </>
  )
}
