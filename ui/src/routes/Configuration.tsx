// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// How the hosts are set up, checked against what is good practice: what fails
// and where, and how each host does.

import { Code as Status } from '@connectrpc/connect'
import { Alert, Button, Group, Loader, SegmentedControl, Stack, Table, Text, TextInput, Title } from '@mantine/core'
import { useInfiniteQuery, useIsFetching, useQuery } from '@tanstack/react-query'
import { useNavigate, useSearch } from '@tanstack/react-router'
import { Severity } from '../components/Severity'
import { TextLink } from '../components/TextLink'
import { CheckState, type Check, type CheckedHost } from '../gen/wardeon/v1/configuration_pb'
import { asked, changesOn, checkedQuery, CONFIGURATION, failing, lines, others, RESULT, score, standing, type CheckChoice, type Only } from '../lib/configuration'
import { ago, count, time } from '../lib/format'
import { call, configuration } from '../lib/hub'
import { MAX_FILTER } from '../lib/inventory'
import { useTyped } from '../lib/useTyped'

const LIMIT = 100
/** At most this many pages are held and drawn. */
const MAX_PAGES = 20

const UNTOLD = 'An agent on Linux tells how its host is set up within two minutes of its start, unless it is an older version or WARDEON_AGENT_INVENTORY is off there.'

const SHOW = [
  { value: 'all', label: 'Checks' },
  { value: 'hosts', label: 'Hosts' },
]

const ONLY: { value: Only | 'all'; label: string }[] = [
  { value: 'all', label: 'All' },
  { value: 'failed', label: 'Fail' },
  { value: 'accepted', label: 'Accepted' },
  { value: 'unknown', label: 'Not known' },
  { value: 'passed', label: 'Pass' },
]

export default function Configuration() {
  const chosen = useSearch({ from: '/configuration' })
  const { show, q = '' } = chosen
  const navigate = useNavigate()
  // What is undefined is left out of the address.
  const go = (change: { [K in keyof CheckChoice]: CheckChoice[K] | undefined }) => void navigate({ to: '/configuration', search: (old) => ({ ...old, ...change }) as CheckChoice, replace: true, resetScroll: false })
  const [typed, type] = useTyped(q, (text) => go({ q: text === '' ? undefined : text }))
  const one = useQuery({ ...checkedQuery(chosen.host ?? ''), enabled: show !== 'hosts' && chosen.host !== undefined }).data?.hosts[0]
  const isUntold = chosen.host !== undefined && one?.toldUnixNanos === 0n
  const busy = useIsFetching({ queryKey: CONFIGURATION }) > 0

  return (
    <Stack gap="lg">
      <Group justify="space-between">
        <Title order={1}>Configuration</Title>
        <Group gap="xs">
          {busy && <Loader size="xs" aria-label="Refreshing" />}
          <SegmentedControl aria-label="What to list" size="xs" value={show ?? 'all'} onChange={(v) => go({ show: v === 'hosts' ? v : undefined, host: undefined, q: typed.trim() === '' ? undefined : typed.trim() })} data={SHOW} />
        </Group>
      </Group>
      <TextInput
        label="Filter"
        placeholder={show === 'hosts' ? 'Part of a name' : 'A word of a check, what it is about such as SSH, or a control such as AC-6'}
        maxLength={MAX_FILTER}
        value={typed}
        onChange={(e) => type(e.currentTarget.value)}
      />
      {show === 'hosts' ? (
        <Hosts filter={q} />
      ) : (
        <>
          <Group gap="xs">
            <SegmentedControl aria-label="Which checks" size="xs" value={chosen.only ?? 'all'} onChange={(v) => go({ only: v === 'all' ? undefined : (v as Only) })} data={ONLY} />
          </Group>
          {chosen.host !== undefined && <OneHost name={chosen.host} all={() => go({ host: undefined })} />}
          {isUntold ? <Alert color="gray" title="Nothing to check yet">{UNTOLD}</Alert> : <List chosen={chosen} />}
        </>
      )}
    </Stack>
  )
}

/** Whose results these are, if they are of one host. */
function OneHost({ name, all }: { name: string; all: () => void }) {
  const host = useQuery(checkedQuery(name))
  const h = host.data?.hosts[0]

  return (
    <>
      <Group gap="xs">
        <Text size="sm">Only <TextLink to="/inventory/$host" params={{ host: name }} size="sm" style={{ wordBreak: 'break-all' }}>{name}</TextLink>. {h !== undefined && `${standing(h)}.`}</Text>
        {host.isPending && <Loader size="xs" aria-label="Loading the host" />}
        <TextLink to="/search" search={{ q: changesOn(name) }} size="sm">How it changed</TextLink>
        <Button variant="default" size="xs" onClick={all}>Show all hosts</Button>
      </Group>
      {host.isError && <Alert color="red" title="Its checks could not be counted">{host.error.message}</Alert>}
      {h !== undefined && h.leftOut > 0 && <Alert color="yellow" title="Not all of its settings fit">There are {count(h.leftOut, 'more setting')} on this host than the hub keeps, so what would pass is shown as not known.</Alert>}
    </>
  )
}

function List({ chosen }: { chosen: CheckChoice }) {
  const ask = asked(chosen)
  const checks = useInfiniteQuery({
    queryKey: [...CONFIGURATION, 'list', ask],
    queryFn: ({ signal, pageParam }) => call(() => configuration.listChecks({ ...ask, limit: LIMIT, offset: pageParam }, { signal, timeoutMs: 10_000 }), [Status.InvalidArgument, Status.NotFound]),
    initialPageParam: 0,
    getNextPageParam: (last, pages) => {
      const held = pages.reduce((n, p) => n + p.checks.length, 0)
      return held >= last.total || last.checks.length === 0 || pages.length >= MAX_PAGES ? undefined : held
    },
    // Not while someone reads further pages: each would be asked for again.
    refetchInterval: (q) => ((q.state.data?.pages.length ?? 0) > 1 ? false : 60_000),
    placeholderData: (before) => before,
  })
  const last = checks.data?.pages.at(-1)

  if (checks.isPending) return <Group gap="xs"><Loader size="xs" /><Text>Loading checks…</Text></Group>
  if (checks.isError) return <Alert color="red" title="The checks could not be loaded">{checks.error.message}</Alert>
  return (
    <>
      {last?.partial && <Alert color="yellow" title="Not every host was looked at">The hub stopped after a few seconds, so more may fail. Choose one host to see how it does.</Alert>}
      {last === undefined || last.total === 0 ? (
        ask.filter !== '' || ask.state !== CheckState.UNSPECIFIED ? (
          <Alert color="gray" title="No checks match">Try another word, or choose All.</Alert>
        ) : (
          <Alert color="gray" title="No checks">The hub has no checks to go by. WARDEON_HUB_CHECKS in its settings may name a folder that is empty.</Alert>
        )
      ) : (
        <>
          <Text size="sm" c="dimmed">{count(last.total, 'check')}. Those that fail come first, the worst before the others.</Text>
          <CheckTable all={checks.data.pages.flatMap((p) => p.checks)} everywhere={ask.host === ''} />
          {checks.hasNextPage && (
            <Group>
              <Button variant="default" loading={checks.isFetchingNextPage} onClick={() => void checks.fetchNextPage()}>Show more checks</Button>
            </Group>
          )}
        </>
      )}
    </>
  )
}

function CheckTable({ all, everywhere }: { all: readonly Check[]; everywhere: boolean }) {
  return (
    <Table.ScrollContainer minWidth={760}>
      <Table highlightOnHover>
        <Table.Thead>
          <Table.Tr>
            <Table.Th>Severity</Table.Th>
            <Table.Th w="50%">Check</Table.Th>
            {everywhere ? (
              <Table.Th>Hosts that fail</Table.Th>
            ) : (
              <>
                <Table.Th>Result</Table.Th>
                <Table.Th w="28%">What was found</Table.Th>
              </>
            )}
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {all.map((c) => (
            <Table.Tr key={c.id}>
              <Table.Td><Severity level={c.severity} /></Table.Td>
              <Table.Td>
                <TextLink to="/configuration/$check" params={{ check: c.id }} fw={500} style={{ wordBreak: 'break-word' }}>{c.title}</TextLink>
                <Text size="sm" c="dimmed">{[c.area, ...c.controls].join(', ')}</Text>
              </Table.Td>
              {everywhere ? (
                <Table.Td>
                  <Text size="sm" {...(c.failed > 0 && { c: 'red' })}>{failing(c)}</Text>
                  {others(c) !== '' && <Text size="sm" c="dimmed">{others(c)}</Text>}
                </Table.Td>
              ) : (
                <>
                  <Table.Td><Text size="sm" {...(c.result?.state === CheckState.FAILED && { c: 'red' })}>{RESULT[c.result?.state ?? CheckState.UNSPECIFIED]}</Text></Table.Td>
                  <Table.Td>{c.result && lines(c.result).map((t, i) => <Text key={i} size="sm" style={{ wordBreak: 'break-word' }}>{t}</Text>)}</Table.Td>
                </>
              )}
            </Table.Tr>
          ))}
        </Table.Tbody>
      </Table>
    </Table.ScrollContainer>
  )
}

function Hosts({ filter }: { filter: string }) {
  const hosts = useInfiniteQuery({
    queryKey: [...CONFIGURATION, 'hosts', filter],
    queryFn: ({ signal, pageParam }) => call(() => configuration.listCheckedHosts({ limit: LIMIT, offset: pageParam, filter }, { signal, timeoutMs: 10_000 }), [Status.InvalidArgument]),
    initialPageParam: 0,
    getNextPageParam: (last, pages) => {
      const held = pages.reduce((n, p) => n + p.hosts.length, 0)
      return held >= last.total || last.hosts.length === 0 || pages.length >= MAX_PAGES ? undefined : held
    },
    // Not while someone reads further pages: each would be asked for again.
    refetchInterval: (q) => ((q.state.data?.pages.length ?? 0) > 1 ? false : 60_000),
    placeholderData: (before) => before,
  })
  const last = hosts.data?.pages.at(-1)
  const total = last?.total ?? 0

  if (hosts.isPending) return <Group gap="xs"><Loader size="xs" /><Text>Loading hosts…</Text></Group>
  if (hosts.isError) return <Alert color="red" title="The hosts could not be loaded">{hosts.error.message}</Alert>
  if (total === 0) {
    return filter !== '' ? (
      <Alert color="gray" title="No hosts match">Try part of a name, or clear the filter.</Alert>
    ) : (
      <Alert color="gray" title="No hosts yet">{UNTOLD}</Alert>
    )
  }
  return (
    <>
      {last?.partial && <Alert color="yellow" title="Not every host was looked at">The hub stopped after a few seconds. Filter by part of a name to see the others.</Alert>}
      <Text size="sm" c="dimmed">{count(total, 'host')}, the worst first. Select one to see what fails on it and what to do.</Text>
      <HostTable hosts={hosts.data.pages.flatMap((p) => p.hosts)} />
      {hosts.hasNextPage && (
        <Group>
          <Button variant="default" loading={hosts.isFetchingNextPage} onClick={() => void hosts.fetchNextPage()}>Show more hosts</Button>
        </Group>
      )}
    </>
  )
}

function HostTable({ hosts }: { hosts: readonly CheckedHost[] }) {
  return (
    <Table.ScrollContainer minWidth={760}>
      <Table highlightOnHover>
        <Table.Thead>
          <Table.Tr>
            <Table.Th w="35%">Host</Table.Th>
            <Table.Th>Passes</Table.Th>
            <Table.Th>Critical</Table.Th>
            <Table.Th>High</Table.Th>
            <Table.Th>All that fail</Table.Th>
            <Table.Th>Accepted</Table.Th>
            <Table.Th>Not known</Table.Th>
            <Table.Th>Told</Table.Th>
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {hosts.map((h) => {
            const known = h.toldUnixNanos > 0n
            return (
              <Table.Tr key={h.name}>
                <Table.Td>
                  <TextLink to="/configuration" search={{ host: h.name }} fw={500} style={{ wordBreak: 'break-all' }}>{h.name}</TextLink>
                  {!known && <Text size="sm" c="dimmed">{standing(h)}</Text>}
                </Table.Td>
                <Table.Td><Text size="sm">{score(h)}</Text></Table.Td>
                {[h.critical, h.high, h.failed, h.accepted, h.unknown].map((n, i) => <Table.Td key={i}><Text size="sm" {...(i === 0 && n > 0 && { c: 'red' })}>{known ? n.toLocaleString() : '—'}</Text></Table.Td>)}
                <Table.Td>{known ? <Text size="sm" title={time(h.toldUnixNanos)}>{ago(h.toldUnixNanos)}</Text> : <Text size="sm" c="dimmed">—</Text>}</Table.Td>
              </Table.Tr>
            )
          })}
        </Table.Tbody>
      </Table>
    </Table.ScrollContainer>
  )
}
