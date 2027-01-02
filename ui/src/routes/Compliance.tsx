// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// The laws and standards that Wardeon can see something of, and how much of
// each holds.

import { Code as Status } from '@connectrpc/connect'
import { Alert, Group, Loader, Stack, Table, Text, TextInput, Title } from '@mantine/core'
import { useQuery } from '@tanstack/react-query'
import { useNavigate, useSearch } from '@tanstack/react-router'
import { TextLink } from '../components/TextLink'
import { UntoldHosts } from '../components/UntoldHosts'
import type { Framework } from '../gen/wardeon/v1/compliance_pb'
import { COMPLIANCE } from '../lib/compliance'
import { count } from '../lib/format'
import { call, compliance } from '../lib/hub'
import { MAX_FILTER } from '../lib/inventory'
import { useTyped } from '../lib/useTyped'

export default function Compliance() {
  const { q = '' } = useSearch({ from: '/compliance' })
  const navigate = useNavigate()
  const [typed, type] = useTyped(q, (text) => void navigate({ to: '/compliance', search: text === '' ? {} : { q: text }, replace: true, resetScroll: false }))
  const list = useQuery({
    queryKey: [...COMPLIANCE, 'list', q],
    queryFn: ({ signal }) => call(() => compliance.listFrameworks({ filter: q }, { signal, timeoutMs: 10_000 }), [Status.InvalidArgument]),
    refetchInterval: 60_000,
    placeholderData: (before) => before,
  })

  return (
    <Stack gap="lg">
      <Group justify="space-between">
        <Title order={1}>Compliance</Title>
        {list.isFetching && <Loader size="xs" aria-label="Refreshing" />}
      </Group>
      <TextInput
        label="Filter"
        placeholder="Part of the name of a host"
        maxLength={MAX_FILTER}
        value={typed}
        onChange={(e) => type(e.currentTarget.value)}
      />
      {list.isPending ? (
        <Group gap="xs"><Loader size="xs" /><Text>Loading frameworks…</Text></Group>
      ) : list.isError ? (
        <Alert color="red" title="The frameworks could not be loaded">{list.error.message}</Alert>
      ) : list.data.frameworks.length === 0 ? (
        <Alert color="gray" title="No frameworks">The hub has none to go by. Its log says why.</Alert>
      ) : q !== '' && list.data.hosts === 0 && list.data.untold === 0 ? (
        <Alert color="gray" title="No hosts match">Try part of a name, or clear the filter.</Alert>
      ) : (
        <>
          {list.data.partial && <Alert color="yellow" title="Not everything was looked at">The hub stopped after a few seconds, so nothing is said to hold. Filter by part of a name to look at fewer hosts.</Alert>}
          <UntoldHosts hosts={list.data.hosts} untold={list.data.untold} names={list.data.untoldHosts} />
          <Text size="sm" c="dimmed">{count(list.data.hosts, 'host')}{q !== '' && ' with this in the name'}. Only requirements are counted that Wardeon can see something of. Each framework asks for more, so nobody complies because everything here holds.</Text>
          <FrameworkTable rows={list.data.frameworks} q={q} />
        </>
      )}
    </Stack>
  )
}

function FrameworkTable({ rows, q }: { rows: readonly Framework[]; q: string }) {
  const search = q === '' ? {} : { q }

  return (
    <Table.ScrollContainer minWidth={560}>
      <Table highlightOnHover>
        <Table.Thead>
          <Table.Tr>
            <Table.Th w="60%">Framework</Table.Th>
            <Table.Th>Fails</Table.Th>
            <Table.Th>Not known</Table.Th>
            <Table.Th>Holds</Table.Th>
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {rows.map((f) => (
            <Table.Tr key={f.id}>
              <Table.Td>
                <TextLink to="/compliance/$id" params={{ id: f.id }} search={search} fw={500} style={{ wordBreak: 'break-word' }}>{f.name}</TextLink>
                <Text size="sm" c="dimmed" style={{ wordBreak: 'break-word' }}>{f.about}</Text>
              </Table.Td>
              <Table.Td><Text size="sm" {...(f.fails > 0 && { c: 'red' })}>{f.fails.toLocaleString()}</Text></Table.Td>
              <Table.Td><Text size="sm">{f.unknown.toLocaleString()}</Text></Table.Td>
              <Table.Td><Text size="sm">{f.holds.toLocaleString()}</Text></Table.Td>
            </Table.Tr>
          ))}
        </Table.Tbody>
      </Table>
    </Table.ScrollContainer>
  )
}
