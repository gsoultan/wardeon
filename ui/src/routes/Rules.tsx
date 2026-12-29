// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// Every rule the hub knows, those that cannot run first.

import { Alert, Badge, Button, Group, Loader, Stack, Table, Text, TextInput, Title } from '@mantine/core'
import { useDebouncedValue } from '@mantine/hooks'
import { useInfiniteQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { RuleState, type Rule } from '../gen/wardeon/v1/detection_pb'
import { Severity } from '../components/Severity'
import { count } from '../lib/format'
import { call, detection } from '../lib/hub'

const LIMIT = 100
/** At most this many pages are held and drawn. */
const MAX_PAGES = 20
const MAX_FILTER = 100

const STATE: Record<RuleState, { label: string; color: string }> = {
  [RuleState.UNSPECIFIED]: { label: 'unknown', color: 'gray' },
  [RuleState.RUNNING]: { label: 'running', color: 'teal' },
  [RuleState.OFF]: { label: 'off', color: 'gray' },
  [RuleState.FAILED]: { label: 'failed', color: 'red' },
}

export default function Rules() {
  const [typed, setTyped] = useState('')
  const [filter] = useDebouncedValue(typed.trim(), 250)
  const rules = useInfiniteQuery({
    queryKey: ['detection', 'rules', filter],
    queryFn: ({ signal, pageParam }) => call(() => detection.listRules({ limit: LIMIT, offset: pageParam, filter }, { signal, timeoutMs: 10_000 })),
    initialPageParam: 0,
    getNextPageParam: (last, pages) => {
      const held = pages.reduce((n, p) => n + p.rules.length, 0)
      return held >= last.total || last.rules.length === 0 || pages.length >= MAX_PAGES ? undefined : held
    },
    placeholderData: (before) => before,
  })
  const total = rules.data?.pages.at(-1)?.total ?? 0

  return (
    <Stack gap="lg">
      <Group justify="space-between" align="flex-end">
        <Title order={1}>Rules</Title>
        {rules.isFetching && <Loader size="xs" aria-label="Refreshing" />}
      </Group>
      <TextInput
        label="Filter"
        placeholder="Name, tag or ATT&CK technique, such as T1110"
        maxLength={MAX_FILTER}
        value={typed}
        onChange={(e) => setTyped(e.currentTarget.value)}
      />
      {rules.isPending ? (
        <Group gap="xs"><Loader size="xs" /><Text>Loading rules…</Text></Group>
      ) : rules.isError ? (
        <Alert color="red" title="Rules could not be loaded">{rules.error.message}</Alert>
      ) : total === 0 ? (
        <Alert color="gray" title="No rules match">Try part of a name, or clear the filter.</Alert>
      ) : (
        <>
          <Text size="sm" c="dimmed">{count(total, 'rule')}. Add your own in the Sigma format to the folder in WARDEON_HUB_RULES, and restart the hub.</Text>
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

/** What a rule was tested on before it was let run. */
function tests(r: Rule): string {
  if (r.attackTests === 0 && r.benignTests === 0) return 'none'
  return `${count(r.attackTests, 'attack')}, ${r.benignTests} benign`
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
                <Text fw={500}>{r.title}</Text>
                <Text size="sm" c="dimmed">{r.description}</Text>
                {r.reason !== '' && <Text size="sm" c="red" style={{ wordBreak: 'break-word' }}>{r.reason}</Text>}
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
