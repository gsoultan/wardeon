// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// What version the hub and its agents are of, what is out, and going there.

import { Code as Status } from '@connectrpc/connect'
import { Alert, Badge, Button, Card, Checkbox, Group, Loader, Modal, SimpleGrid, Stack, Table, Text, Title } from '@mantine/core'
import { useDisclosure } from '@mantine/hooks'
import { IconDownload, IconPlayerStop, IconRefresh } from '@tabler/icons-react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { TextLink } from '../components/TextLink'
import { Role } from '../gen/wardeon/v1/access_pb'
import { UpdateMode, UpdateStage, type AgentsUpdate, type FailedAgent, type GetUpdatesResponse } from '../gen/wardeon/v1/update_pb'
import { ago, count, searchFor, time } from '../lib/format'
import { call, updates } from '../lib/hub'
import { doing, ended, isMoving } from '../lib/updates'
import { sessionQuery } from '../queryClient'

const KEY = ['updates']

const MODE: Record<UpdateMode, string> = {
  [UpdateMode.UNSPECIFIED]: '',
  [UpdateMode.OFF]: 'The hub looks only when you ask.',
  [UpdateMode.TELL]: 'The hub looks once a day and raises an alert when there is one.',
  [UpdateMode.INSTALL]: 'The hub looks once a day, installs what it finds, and then updates the agents.',
}

/** Asks the hub for something and then what it is doing about it. */
function useAsk<T>(run: (input: T) => Promise<unknown>, onSuccess?: () => void) {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (input: T) => call(() => run(input), [Status.FailedPrecondition]),
    onSuccess: () => {
      onSuccess?.()
      return client.invalidateQueries({ queryKey: KEY })
    },
  })
}

export default function Updates() {
  const mayChange = useQuery(sessionQuery).data?.session?.role === Role.ADMIN
  const now = useQuery({
    queryKey: KEY,
    queryFn: ({ signal }) => call(() => updates.getUpdates({}, { signal, timeoutMs: 10_000 })),
    refetchInterval: (q) => (isMoving(q.state.data) ? 2_000 : 30_000),
  })
  const check = useAsk(() => updates.checkForUpdates({}, { timeoutMs: 10_000 }))
  const u = now.data
  // It is away while it is replaced; what it said last still holds.
  const away = now.isError && u?.stage === UpdateStage.INSTALLING

  return (
    <Stack gap="lg">
      <Group justify="space-between">
        <Title order={1}>Updates</Title>
        <Group gap="xs">
          {now.isFetching && <Loader size="xs" aria-label="Refreshing" />}
          {mayChange && u && (
            <Button variant="default" leftSection={<IconRefresh size={16} aria-hidden />} loading={check.isPending || u.stage === UpdateStage.CHECKING} disabled={u.stage !== UpdateStage.IDLE} onClick={() => check.mutate(undefined)}>
              Look for a new version
            </Button>
          )}
        </Group>
      </Group>
      {check.isError && <Alert color="red" title="The hub does not look" role="alert">{check.error.message}</Alert>}
      {now.isPending ? (
        <Group gap="xs"><Loader size="xs" /><Text>Loading versions…</Text></Group>
      ) : now.isError && !away ? (
        <Alert color="red" title="Versions could not be loaded">{now.error.message}</Alert>
      ) : u === undefined ? null : (
        <>
          <Hub u={u} mayChange={mayChange} />
          {u.agents && <Agents a={u.agents} version={u.version} behind={u.newer} mayChange={mayChange} />}
        </>
      )}
    </Stack>
  )
}

function Hub({ u, mayChange }: { u: GetUpdatesResponse; mayChange: boolean }) {
  const [opened, dialog] = useDisclosure()
  const at = doing(u.stage)
  const last = u.last && ended(u.last)
  // What the card of the last update says is not said twice.
  const problem = u.problem === u.last?.why ? '' : u.problem

  return (
    <>
      {at !== undefined && <Alert color="teal" role="status" icon={<Loader size="xs" />}>{at}</Alert>}
      {problem !== '' && <Alert color="red" title={u.checkedUnixNanos > 0n && u.latest === '' ? 'The hub found no release' : 'The last try did not work'}><Text size="sm" style={{ wordBreak: 'break-word' }}>{problem}</Text></Alert>}
      {u.newer && at === undefined && (
        <Alert color="teal" title={`Wardeon ${u.latest} is out`}>
          <Stack gap="sm" align="flex-start">
            <Text size="sm">{u.cannot === '' ? (mayChange ? 'It is signed by Wardeon. If it does not work on this host, the version you have comes back by itself.' : 'An administrator can install it.') : `This hub cannot install it: ${u.cannot}.`}</Text>
            {mayChange && u.cannot === '' && <Button leftSection={<IconDownload size={16} aria-hidden />} onClick={dialog.open}>Update to {u.latest}</Button>}
          </Stack>
        </Alert>
      )}
      {!u.newer && u.cannot !== '' && <Alert color="gray" title="This hub does not update itself">It cannot: {u.cannot}.</Alert>}
      <SimpleGrid cols={{ base: 1, sm: 2, lg: 3 }}>
        <Card withBorder>
          <Text size="sm" c="dimmed">This hub</Text>
          <Text fw={600} size="xl" mt="xs">{u.version}</Text>
          <Text size="sm" c="dimmed">{MODE[u.mode]}</Text>
        </Card>
        <Card withBorder>
          <Text size="sm" c="dimmed">Newest release</Text>
          <Text fw={600} size="xl" mt="xs">{u.latest === '' ? '—' : u.latest}</Text>
          <Text size="sm" c="dimmed" title={u.checkedUnixNanos === 0n ? undefined : time(u.checkedUnixNanos)}>
            {u.checkedUnixNanos === 0n ? 'Not looked for since the hub started' : `Looked for ${ago(u.checkedUnixNanos)}`}
          </Text>
        </Card>
        <Card withBorder>
          <Text size="sm" c="dimmed">Last update of the hub</Text>
          {u.last === undefined || last === undefined ? (
            <>
              <Text fw={600} size="xl" mt="xs">—</Text>
              <Text size="sm" c="dimmed">None yet</Text>
            </>
          ) : (
            <>
              <Group gap="xs" mt="xs" mb={4}>
                <Text fw={600} size="xl">{ago(u.last.timeUnixNanos)}</Text>
                <Badge variant="light" miw="max-content" color={last.color}>{last.label}</Badge>
              </Group>
              <Text size="sm" c="dimmed" title={time(u.last.timeUnixNanos)} style={{ wordBreak: 'break-word' }}>{last.text}</Text>
            </>
          )}
        </Card>
      </SimpleGrid>
      <Modal opened={opened} onClose={dialog.close} title="Update the hub">
        <Install version={u.latest} close={dialog.close} />
      </Modal>
    </>
  )
}

function Install({ version, close }: { version: string; close: () => void }) {
  const [agents, setAgents] = useState(true)
  const install = useAsk(() => updates.installUpdate({ version, agents }, { timeoutMs: 10_000 }), close)

  return (
    <Stack gap="md">
      <Text>The hub goes to <Text span fw={600}>{version}</Text>. It is away for a few seconds, and everybody signs in again. Agents keep what happens meanwhile and send it after that.</Text>
      <Checkbox label="Then update the agents" description="One goes first. Each that comes back with the new version lets one more go, and it stops if more than one in ten fail." checked={agents} onChange={(e) => setAgents(e.currentTarget.checked)} />
      {install.isError && <Alert color="red" title="The hub is not updated" role="alert">{install.error.message}</Alert>}
      <Group justify="flex-end">
        <Button variant="default" onClick={close}>Cancel</Button>
        <Button loading={install.isPending} onClick={() => install.mutate(undefined)}>Update to {version}</Button>
      </Group>
    </Stack>
  )
}

/** `behind`: a later release than `version`, the hub's, is out. The hub has nothing to give the agents then. */
function Agents({ a, version, behind, mayChange }: { a: AgentsUpdate; version: string; behind: boolean; mayChange: boolean }) {
  const go = useAsk(() => updates.updateAgents({}, { timeoutMs: 10_000 }))
  const stop = useAsk(() => updates.stopUpdatingAgents({}, { timeoutMs: 10_000 }))
  const failed = go.error ?? stop.error
  const known = a.current + a.older + a.byHand

  return (
    <Stack gap="md">
      <Group justify="space-between">
        <Title order={2} size="h4">Agents</Title>
        {mayChange && (a.going ? (
          <Button variant="default" leftSection={<IconPlayerStop size={16} aria-hidden />} loading={stop.isPending} onClick={() => stop.mutate(undefined)}>Ask no more agents</Button>
        ) : a.older > 0 && !behind && (
          <Button leftSection={<IconDownload size={16} aria-hidden />} loading={go.isPending} onClick={() => go.mutate(undefined)}>Update {count(a.older, 'agent')} to {version}</Button>
        ))}
      </Group>
      {failed && <Alert color="red" title="Nothing was changed" role="alert">{failed.message}</Alert>}
      {a.stopped !== '' && a.older > 0 && <Alert color="yellow" title="No further agent is asked to update">It stopped: {a.stopped}. The agents run the version they have.</Alert>}
      {known === 0 ? (
        <Alert color="gray" title="No agent has called since the hub started">Each is counted here once it calls, which it does every minute.</Alert>
      ) : (
        <Text>
          {a.current.toLocaleString()} of {count(known, 'agent')} {a.current === 1 ? 'is' : 'are'} of the hub's version.
          {a.underWay > 0 && ` ${count(a.underWay, 'agent')} ${a.underWay === 1 ? 'is' : 'are'} on the way.`}
          {a.going && (a.older > a.underWay ? ' The others follow.' : a.older === 0 && ' One that was off is updated when it calls again.')}
          {!a.going && a.older > 0 && behind && ` ${count(a.older, 'older agent')} can follow once the hub is updated.`}
          {a.byHand > 0 && ` ${count(a.byHand, 'older agent')} cannot update ${a.byHand === 1 ? 'itself' : 'themselves'}: update ${a.byHand === 1 ? 'it' : 'them'} the way ${a.byHand === 1 ? 'it was' : 'they were'} installed.`}
        </Text>
      )}
      {a.failed.length > 0 && <Failed agents={a.failed} />}
    </Stack>
  )
}

function Failed({ agents }: { agents: readonly FailedAgent[] }) {
  return (
    <Table.ScrollContainer minWidth={480}>
      <Table highlightOnHover>
        <Table.Thead>
          <Table.Tr>
            <Table.Th w="30%">Not updated</Table.Th>
            <Table.Th>Why</Table.Th>
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {agents.map((f) => (
            <Table.Tr key={f.name}>
              <Table.Td><TextLink to="/search" search={{ q: searchFor('agent.name', f.name) }} fw={500} style={{ wordBreak: 'break-all' }}>{f.name}</TextLink></Table.Td>
              <Table.Td><Text size="sm" style={{ wordBreak: 'break-word' }}>{f.why}</Text></Table.Td>
            </Table.Tr>
          ))}
        </Table.Tbody>
      </Table>
    </Table.ScrollContainer>
  )
}
