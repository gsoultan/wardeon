// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// What is known to be wrong with what is installed on the hosts, and on which.

import { Code as Status } from '@connectrpc/connect'
import { Alert, Anchor, Badge, Button, Group, Loader, SegmentedControl, Stack, Table, Text, TextInput, Title } from '@mantine/core'
import { IconRefresh } from '@tabler/icons-react'
import { useInfiniteQuery, useIsFetching, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useNavigate, useSearch } from '@tanstack/react-router'
import { TextLink } from '../components/TextLink'
import { VulnerableHostState, type GetVulnerabilityStatusResponse, type Vulnerability, type VulnerableHost } from '../gen/wardeon/v1/vulnerability_pb'
import { ago, count, sentence, time } from '../lib/format'
import { call, vulnerabilities } from '../lib/hub'
import { MAX_FILTER } from '../lib/inventory'
import { useTyped } from '../lib/useTyped'
import { asked, first, hostQuery, LEVEL, likely, remedy, standing, statusQuery, VULNERABILITIES, type Least, type Only, type WeakChoice } from '../lib/vulnerabilities'
import { mayWork } from '../lib/work'
import { sessionQuery } from '../queryClient'

const LIMIT = 100
/** At most this many pages are held and drawn. */
const MAX_PAGES = 20
const SOURCES = 'https://github.com/gsoultan/wardeon#vulnerabilities'

const SHOW = [
  { value: 'all', label: 'Vulnerabilities' },
  { value: 'hosts', label: 'Hosts' },
]

const ONLY: { value: Only | 'all'; label: string }[] = [
  { value: 'all', label: 'All' },
  { value: 'fixable', label: 'Can be fixed' },
  { value: 'exploited', label: 'Used by attackers' },
]

const LEVELS: { value: Least | 'any'; label: string }[] = [
  { value: 'any', label: 'Any severity' },
  { value: 'medium', label: 'Medium and up' },
  { value: 'high', label: 'High and up' },
  { value: 'critical', label: 'Critical' },
]

export default function Vulnerabilities() {
  const chosen = useSearch({ from: '/vulnerabilities' })
  const { show, q = '' } = chosen
  const navigate = useNavigate()
  // What is undefined is left out of the address.
  const go = (change: { [K in keyof WeakChoice]: WeakChoice[K] | undefined }) => void navigate({ to: '/vulnerabilities', search: (old) => ({ ...old, ...change }) as WeakChoice, replace: true, resetScroll: false })
  const [typed, type] = useTyped(q, (text) => go({ q: text === '' ? undefined : text }))
  const busy = useIsFetching({ queryKey: VULNERABILITIES }) > 0
  const status = useQuery(statusQuery)
  const s = status.isError ? undefined : status.data
  const isOn = s !== undefined && s.on && (s.madeUnixNanos > 0n || s.compared > 0)

  return (
    <Stack gap="lg">
      <Group justify="space-between">
        <Title order={1}>Vulnerabilities</Title>
        <Group gap="xs">
          {busy && <Loader size="xs" aria-label="Refreshing" />}
          {isOn && <SegmentedControl aria-label="What to list" size="xs" value={show ?? 'all'} onChange={(v) => go({ show: v === 'hosts' ? v : undefined, host: undefined, q: typed.trim() === '' ? undefined : typed.trim() })} data={SHOW} />}
        </Group>
      </Group>
      {status.isPending ? (
        <Group gap="xs"><Loader size="xs" /><Text>Loading vulnerabilities…</Text></Group>
      ) : status.isError ? (
        <Alert color="red" title="The vulnerabilities could not be loaded">{status.error.message}</Alert>
      ) : (
        <Notice s={status.data} />
      )}
      {isOn && (
        <>
          <TextInput
            label="Filter"
            placeholder={show === 'hosts' ? 'Part of a name' : 'A number such as CVE-2024-3094, a package, a word of the description, or a host'}
            maxLength={MAX_FILTER}
            value={typed}
            onChange={(e) => type(e.currentTarget.value)}
          />
          {show === 'hosts' ? (
            <Hosts filter={q} />
          ) : (
            <>
              <Group gap="xs">
                <SegmentedControl aria-label="Which vulnerabilities" size="xs" value={chosen.only ?? 'all'} onChange={(v) => go({ only: v === 'all' ? undefined : (v as Only) })} data={ONLY} />
                <SegmentedControl aria-label="Lowest severity" size="xs" value={chosen.least ?? 'any'} onChange={(v) => go({ least: v === 'any' ? undefined : (v as Least) })} data={LEVELS} />
              </Group>
              {chosen.host !== undefined && <OneHost name={chosen.host} all={() => go({ host: undefined })} />}
              <List chosen={chosen} />
            </>
          )}
        </>
      )}
      {s?.on && <Source s={s} />}
    </Stack>
  )
}

/** What keeps the hub from finding any, or from knowing the newest. */
function Notice({ s }: { s: GetVulnerabilityStatusResponse }) {
  const none = s.madeUnixNanos === 0n
  if (!s.on) return <Alert color="gray" title="This hub does not look for vulnerabilities">WARDEON_HUB_VULNERABILITIES is off in its settings.</Alert>
  if (s.checking) return <Alert color="teal" role="status" icon={<Loader size="xs" />}>The hub looks for a newer list.</Alert>
  if (s.problem !== '') {
    return (
      <Alert color="red" title="The hub could not get the newest list">
        <Text size="sm" style={{ wordBreak: 'break-word' }}>{sentence(s.problem)}{none ? '' : ` It goes on with the one from ${time(s.madeUnixNanos)}.`}</Text>
      </Alert>
    )
  }
  if (none) return <Alert color="gray" title="No list yet">The hub gets the list of known vulnerabilities within a quarter of an hour of its start, and then compares each host with it.</Alert>
  return null
}

/** How old the list is, whose it is, and a way to get a newer one. */
function Source({ s }: { s: GetVulnerabilityStatusResponse }) {
  const works = mayWork(useQuery(sessionQuery).data?.session?.role)
  const client = useQueryClient()
  const look = useMutation({
    mutationFn: () => call(() => vulnerabilities.checkVulnerabilities({}, { timeoutMs: 10_000 }), [Status.FailedPrecondition]),
    onSuccess: () => client.invalidateQueries({ queryKey: VULNERABILITIES }),
  })
  const hosts = [`${count(s.compared, 'host')} compared with it`, s.waiting > 0 && `${s.waiting.toLocaleString()} not yet`, s.notListed > 0 && `${s.notListed.toLocaleString()} of a system that is not in it`]

  return (
    <Stack gap="xs">
      <Title order={2} size="h4">The list they are from</Title>
      {s.madeUnixNanos > 0n && (
        <Text size="sm">
          Made <Text span title={time(s.madeUnixNanos)}>{ago(s.madeUnixNanos)}</Text>, {s.checkedUnixNanos === 0n ? 'and no newer one looked for since the hub started' : <>a newer one looked for <Text span title={time(s.checkedUnixNanos)}>{ago(s.checkedUnixNanos)}</Text></>}. {hosts.filter((t) => t !== false).join(', ')}.
        </Text>
      )}
      <Text size="sm" c="dimmed">
        What is wrong and what fixes it is from Debian, Ubuntu, Red Hat, AlmaLinux, Rocky Linux and SUSE themselves, gathered by OSV. What attackers use is from CISA, and the chance that they will from FIRST. See <Anchor size="sm" href={SOURCES} target="_blank" rel="noreferrer">what of it is used, and under which licences</Anchor>.
      </Text>
      {look.isError && <Alert color="red" title="The hub does not look" role="alert" withCloseButton closeButtonLabel="Dismiss" onClose={look.reset}>{look.error.message}</Alert>}
      {works && (
        <Group gap="xs">
          <Button variant="default" leftSection={<IconRefresh size={16} aria-hidden />} loading={look.isPending || s.checking} onClick={() => look.mutate()}>Look for a newer list</Button>
        </Group>
      )}
    </Stack>
  )
}

/** Whose vulnerabilities these are, if they are of one host. */
function OneHost({ name, all }: { name: string; all: () => void }) {
  const host = useQuery(hostQuery(name))
  const h = host.data?.hosts[0]

  return (
    <>
      <Group gap="xs">
        <Text size="sm">Only what is on <TextLink to="/inventory/$host" params={{ host: name }} size="sm" style={{ wordBreak: 'break-all' }}>{name}</TextLink>. {h !== undefined && `${standing(h)}.`}</Text>
        {host.isPending && <Loader size="xs" aria-label="Loading the host" />}
        <Button variant="default" size="xs" onClick={all}>Show all hosts</Button>
      </Group>
      {host.isError && <Alert color="red" title="Its vulnerabilities could not be counted">{host.error.message}</Alert>}
      {h !== undefined && h.restart > 0 && <Alert color="yellow" title="This host has to be restarted">That removes {count(h.restart, 'vulnerability', 'vulnerabilities')}: the updates are installed, but what was started before them still runs.</Alert>}
      {h !== undefined && h.leftOut > 0 && <Alert color="yellow" title="Not all of them fit">There are {count(h.leftOut, 'more vulnerability', 'more vulnerabilities')} on this host than the hub keeps. The worst are here.</Alert>}
    </>
  )
}

function List({ chosen }: { chosen: WeakChoice }) {
  const ask = asked(chosen)
  const found = useInfiniteQuery({
    queryKey: [...VULNERABILITIES, 'list', ask],
    queryFn: ({ signal, pageParam }) => call(() => vulnerabilities.listVulnerabilities({ ...ask, limit: LIMIT, offset: pageParam }, { signal, timeoutMs: 10_000 }), [Status.InvalidArgument, Status.NotFound]),
    initialPageParam: 0,
    getNextPageParam: (last, pages) => {
      const held = pages.reduce((n, p) => n + p.vulnerabilities.length, 0)
      return held >= last.total || last.vulnerabilities.length === 0 || pages.length >= MAX_PAGES ? undefined : held
    },
    // Not while someone reads further pages: each would be asked for again.
    refetchInterval: (q) => ((q.state.data?.pages.length ?? 0) > 1 ? false : 60_000),
    placeholderData: (before) => before,
  })
  const last = found.data?.pages.at(-1)

  if (found.isPending) return <Group gap="xs"><Loader size="xs" /><Text>Loading vulnerabilities…</Text></Group>
  if (found.isError) return <Alert color="red" title="The vulnerabilities could not be loaded">{found.error.message}</Alert>
  return (
    <>
      {last?.partial && <Alert color="yellow" title="Not every host was looked at">The hub stopped after a few seconds, so there may be more. Choose one host to see all that is on it.</Alert>}
      {last === undefined || last.total === 0 ? (
        ask.filter !== '' || ask.exploited || ask.fixable || chosen.least !== undefined ? (
          <Alert color="gray" title="No vulnerabilities match">Try part of a name, a lower severity, or choose All.</Alert>
        ) : ask.host !== '' ? (
          <Alert color="gray" title="No vulnerabilities on this host">If it was compared with the list, nothing is known to be wrong with the packages on it.</Alert>
        ) : (
          <Alert color="gray" title="No vulnerabilities yet">What is known to be wrong with the packages on a host appears here once it is compared with the list.</Alert>
        )
      ) : (
        <>
          <Text size="sm" c="dimmed">{count(last.total, 'vulnerability', 'vulnerabilities')}. Those that attackers use come first, then those that can be fixed, then the worst.</Text>
          <WeakTable all={found.data.pages.flatMap((p) => p.vulnerabilities)} everywhere={ask.host === ''} />
          {found.hasNextPage && (
            <Group>
              <Button variant="default" loading={found.isFetchingNextPage} onClick={() => void found.fetchNextPage()}>Show more vulnerabilities</Button>
            </Group>
          )}
        </>
      )}
    </>
  )
}

function WeakTable({ all, everywhere }: { all: readonly Vulnerability[]; everywhere: boolean }) {
  return (
    <Table.ScrollContainer minWidth={760}>
      <Table highlightOnHover>
        <Table.Thead>
          <Table.Tr>
            <Table.Th>Severity</Table.Th>
            <Table.Th w="50%">Vulnerability</Table.Th>
            <Table.Th>Chance of use within 30 days</Table.Th>
            {everywhere ? (
              <>
                <Table.Th>Package</Table.Th>
                <Table.Th>Hosts</Table.Th>
              </>
            ) : (
              <Table.Th w="28%">What to do</Table.Th>
            )}
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {all.map((v) => (
            <Table.Tr key={v.cve}>
              <Table.Td>
                <Badge variant="light" miw="max-content" color={LEVEL[v.level].color}>{LEVEL[v.level].label}</Badge>
                {v.score > 0 && <Text size="sm" c="dimmed">CVSS {v.score.toFixed(1)}</Text>}
              </Table.Td>
              <Table.Td>
                <Group gap="xs">
                  <TextLink to="/vulnerabilities/$cve" params={{ cve: v.cve }} fw={500}>{v.cve}</TextLink>
                  {v.exploited && <Badge variant="light" miw="max-content" color="red">{v.ransom ? 'used for ransom' : 'used by attackers'}</Badge>}
                </Group>
                {v.description !== '' && <Text size="sm" c="dimmed" lineClamp={2} title={v.description} style={{ wordBreak: 'break-word' }}>{v.description}</Text>}
              </Table.Td>
              <Table.Td><Text size="sm">{likely(v.likelihood)}</Text></Table.Td>
              {everywhere ? (
                <>
                  <Table.Td><Text size="sm" ff="monospace" title={v.packages.join(', ')} style={{ wordBreak: 'break-word' }}>{first(v.packages)}</Text></Table.Td>
                  <Table.Td>
                    <Text size="sm">{v.hosts.toLocaleString()}</Text>
                    {v.fixableHosts > 0 && <Text size="sm" c="dimmed">{v.fixableHosts === v.hosts ? 'can be fixed' : `can be fixed on ${v.fixableHosts.toLocaleString()}`}</Text>}
                  </Table.Td>
                </>
              ) : (
                <Table.Td>{v.on.map((p) => <Text key={`${p.name} ${p.version}`} size="sm" style={{ wordBreak: 'break-word' }}>{remedy(p)}</Text>)}</Table.Td>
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
    queryKey: [...VULNERABILITIES, 'hosts', filter],
    queryFn: ({ signal, pageParam }) => call(() => vulnerabilities.listVulnerableHosts({ limit: LIMIT, offset: pageParam, filter }, { signal, timeoutMs: 10_000 }), [Status.InvalidArgument]),
    initialPageParam: 0,
    getNextPageParam: (last, pages) => {
      const held = pages.reduce((n, p) => n + p.hosts.length, 0)
      return held >= last.total || last.hosts.length === 0 || pages.length >= MAX_PAGES ? undefined : held
    },
    // Not while someone reads further pages: each would be asked for again.
    refetchInterval: (q) => ((q.state.data?.pages.length ?? 0) > 1 ? false : 60_000),
    placeholderData: (before) => before,
  })
  const total = hosts.data?.pages.at(-1)?.total ?? 0

  if (hosts.isPending) return <Group gap="xs"><Loader size="xs" /><Text>Loading hosts…</Text></Group>
  if (hosts.isError) return <Alert color="red" title="The hosts could not be loaded">{hosts.error.message}</Alert>
  if (total === 0) {
    return filter !== '' ? (
      <Alert color="gray" title="No hosts match">Try part of a name, or clear the filter.</Alert>
    ) : (
      <Alert color="gray" title="No hosts yet">An agent tells what is installed on its host within two minutes of its start, unless WARDEON_AGENT_INVENTORY is off there.</Alert>
    )
  }
  return (
    <>
      <Text size="sm" c="dimmed">{count(total, 'host')}. Select one to see what is wrong with it and what to do.</Text>
      <HostTable hosts={hosts.data.pages.flatMap((p) => p.hosts)} />
      {hosts.hasNextPage && (
        <Group>
          <Button variant="default" loading={hosts.isFetchingNextPage} onClick={() => void hosts.fetchNextPage()}>Show more hosts</Button>
        </Group>
      )}
    </>
  )
}

function HostTable({ hosts }: { hosts: readonly VulnerableHost[] }) {
  return (
    <Table.ScrollContainer minWidth={760}>
      <Table highlightOnHover>
        <Table.Thead>
          <Table.Tr>
            <Table.Th w="35%">Host</Table.Th>
            <Table.Th>Used by attackers</Table.Th>
            <Table.Th>Can be fixed</Table.Th>
            <Table.Th>Critical</Table.Th>
            <Table.Th>High</Table.Th>
            <Table.Th>All</Table.Th>
            <Table.Th>Compared</Table.Th>
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {hosts.map((h) => {
            const known = h.state === VulnerableHostState.COMPARED
            return (
              <Table.Tr key={h.name}>
                <Table.Td>
                  <TextLink to="/vulnerabilities" search={{ host: h.name }} fw={500} style={{ wordBreak: 'break-all' }}>{h.name}</TextLink>
                  {!known && <Text size="sm" c="dimmed">{standing(h)}</Text>}
                  {h.restart > 0 && <Text size="sm" c="dimmed">A restart removes {h.restart.toLocaleString()}</Text>}
                </Table.Td>
                {[h.exploited, h.fixable, h.critical, h.high, h.total].map((n, i) => <Table.Td key={i}><Text size="sm" {...(i === 0 && n > 0 && { c: 'red' })}>{known ? n.toLocaleString() : '—'}</Text></Table.Td>)}
                <Table.Td>{known ? <Text size="sm" title={time(h.comparedUnixNanos)}>{ago(h.comparedUnixNanos)}</Text> : <Text size="sm" c="dimmed">—</Text>}</Table.Td>
              </Table.Tr>
            )
          })}
        </Table.Tbody>
      </Table>
    </Table.ScrollContainer>
  )
}
