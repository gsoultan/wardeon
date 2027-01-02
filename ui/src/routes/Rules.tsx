// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// Every rule the hub knows, those that cannot run first.

import { Alert, Badge, Button, Group, Loader, Stack, Table, Text, TextInput, Title } from '@mantine/core'
import { notifications } from '@mantine/notifications'
import { IconPlus, IconRefresh } from '@tabler/icons-react'
import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useNavigate, useSearch } from '@tanstack/react-router'
import { Role } from '../gen/wardeon/v1/access_pb'
import { RuleState, type Rule } from '../gen/wardeon/v1/detection_pb'
import { Severity } from '../components/Severity'
import { TextLink } from '../components/TextLink'
import { count, sentence } from '../lib/format'
import { call, detection, rules as hubRules } from '../lib/hub'
import { afresh, CHANGE_MS, MAX_FILTER, RULES, STATE, tests } from '../lib/rules'
import { useTyped } from '../lib/useTyped'
import { sessionQuery } from '../queryClient'

const LIMIT = 100
/** At most this many pages are held and drawn. */
const MAX_PAGES = 20

export default function Rules() {
  const { q: filter = '' } = useSearch({ from: '/rules' })
  const navigate = useNavigate()
  const client = useQueryClient()
  const [typed, type] = useTyped(filter, (q) => void navigate({ to: '/rules', search: q === '' ? {} : { q }, replace: true, resetScroll: false }))
  const mayChange = useQuery(sessionQuery).data?.session?.role === Role.ADMIN
  const reload = useMutation({
    mutationFn: () => call(() => hubRules.reloadRules({}, { timeoutMs: CHANGE_MS })),
    onSuccess: (r) => {
      notifications.show({ title: 'The folder is read again', message: `${count(r.running, 'rule')} run${r.running === 1 ? 's' : ''}${r.failed > 0 ? `, and ${r.failed.toLocaleString()} cannot` : ''}.` })
      return afresh(client)
    },
  })
  const rules = useInfiniteQuery({
    queryKey: [...RULES, 'list', filter],
    queryFn: ({ signal, pageParam }) => call(() => detection.listRules({ limit: LIMIT, offset: pageParam, filter }, { signal, timeoutMs: 10_000 })),
    initialPageParam: 0,
    getNextPageParam: (last, pages) => {
      const held = pages.reduce((n, p) => n + p.rules.length, 0)
      return held >= last.total || last.rules.length === 0 || pages.length >= MAX_PAGES ? undefined : held
    },
    placeholderData: (before) => before,
  })
  const last = rules.data?.pages.at(-1)
  const [total, unreadable] = [last?.total ?? 0, last?.unreadable ?? 0]

  return (
    <Stack gap="lg">
      <Group justify="space-between">
        <Title order={1}>Rules</Title>
        <Group gap="xs">
          {rules.isFetching && <Loader size="xs" aria-label="Refreshing" />}
          {mayChange && <Button variant="default" leftSection={<IconRefresh size={16} aria-hidden />} loading={reload.isPending} onClick={() => reload.mutate()}>Read the folder again</Button>}
          {mayChange && <Button leftSection={<IconPlus size={16} aria-hidden />} onClick={() => void navigate({ to: '/rules/new', search: {} })}>Add a rule</Button>}
        </Group>
      </Group>
      {reload.isError && <Alert color="red" title="The folder is not read" role="alert">{reload.error.message}</Alert>}
      {unreadable > 0 && <Alert color="yellow" title={`${count(unreadable, 'rule')} cannot be used`}>This version of Wardeon cannot read them, so nothing is held against them. They are kept for a newer one.</Alert>}
      <TextInput
        label="Filter"
        placeholder="Name, tag or ATT&CK technique, such as T1110"
        maxLength={MAX_FILTER}
        value={typed}
        onChange={(e) => type(e.currentTarget.value)}
      />
      {rules.isPending ? (
        <Group gap="xs"><Loader size="xs" /><Text>Loading rules…</Text></Group>
      ) : rules.isError ? (
        <Alert color="red" title="Rules could not be loaded">{rules.error.message}</Alert>
      ) : total === 0 ? (
        <Alert color="gray" title="No rules match">Try part of a name, or clear the filter.</Alert>
      ) : (
        <>
          <Text size="sm" c="dimmed">{count(total, 'rule')}, in the Sigma format. {mayChange ? 'Write your own here, or put files with them in the folder of WARDEON_HUB_RULES and have it read again.' : 'An administrator can write more, change them and turn them off.'}</Text>
          <RuleTable rules={rules.data.pages.flatMap((p) => p.rules)} />
          {rules.hasNextPage && (
            <Group>
              <Button variant="default" loading={rules.isFetchingNextPage} onClick={() => void rules.fetchNextPage()}>Show more rules</Button>
            </Group>
          )}
        </>
      )}
    </Stack>
  )
}

function RuleTable({ rules }: { rules: readonly Rule[] }) {
  return (
    <Table.ScrollContainer minWidth={760}>
      <Table highlightOnHover>
        <Table.Thead>
          <Table.Tr>
            <Table.Th>State</Table.Th>
            <Table.Th>Severity</Table.Th>
            <Table.Th w="55%">Rule</Table.Th>
            <Table.Th>Tests passed</Table.Th>
            <Table.Th>From</Table.Th>
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {rules.map((r, i) => (
            <Table.Tr key={`${r.id}-${i}`}>
              <Table.Td><Badge variant="light" miw="max-content" color={STATE[r.state].color}>{STATE[r.state].label}</Badge></Table.Td>
              <Table.Td><Severity level={r.severity} /></Table.Td>
              <Table.Td>
                {r.id === '' ? <Text fw={500} style={{ wordBreak: 'break-word' }}>{r.title}</Text> : <TextLink to="/rules/$id" params={{ id: r.id }} fw={500} style={{ wordBreak: 'break-word' }}>{r.title || r.id}</TextLink>}
                <Text size="sm" c="dimmed">{r.description}</Text>
                {r.reason !== '' && <Text size="sm" c="red" style={{ wordBreak: 'break-word' }}>{sentence(r.reason)}</Text>}
                {r.state === RuleState.RUNNING && !r.raises && <Text size="sm" c="dimmed">Raises no alert itself; other rules build on it.</Text>}
              </Table.Td>
              <Table.Td><Text size="sm">{tests(r)}</Text></Table.Td>
              <Table.Td><Text size="sm" style={{ wordBreak: 'break-all' }}>{r.origin}</Text></Table.Td>
            </Table.Tr>
          ))}
        </Table.Tbody>
      </Table>
    </Table.ScrollContainer>
  )
}
