// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// One panel of a dashboard: the answer to its question, as a number, a chart,
// the largest groups or the events themselves. What it shows was written by
// hosts an attacker may control: text only.

import { ActionIcon, Alert, Box, Card, Group, Loader, Menu, Table, Text, Title } from '@mantine/core'
import { Code as Status } from '@connectrpc/connect'
import { IconChartBar, IconDotsVertical, IconDownload, IconSearch, IconTable } from '@tabler/icons-react'
import { useQuery } from '@tanstack/react-query'
import { useNavigate } from '@tanstack/react-router'
import { useState } from 'react'
import { Look, Subject, type CountResponse, type Panel, type Question, type Tally } from '../gen/wardeon/v1/dashboard_pb'
import { addsUp, csv, DASHBOARDS, figure, fileName, groupName, isOfBytes, isOfNothing, measured, remarks, rowsOf, series, short, shortfall, shownBy, unseen, wayTo } from '../lib/dashboards'
import { since, time } from '../lib/format'
import { call, dashboards, hub } from '../lib/hub'
import { counts } from '../lib/turns'
import { useUi } from '../store/ui'
import { EventTable } from './EventTable'
import { TextLink } from './TextLink'
import { TimeChart } from './TimeChart'

/** Longer than the hub gives itself for one. */
const WAIT_MS = 15_000

/**
 * Coming back to a dashboard counts again only after this long, and turning
 * to its window never does.
 */
const FRESH = { staleTime: 60_000, refetchOnWindowFocus: false, refetchOnReconnect: false } as const

/** What is asked for is the same for the same question, whatever the panel is called. */
function ask(p: Panel) {
  const q = p.question
  return [p.look, shownBy(p), q?.subject, q?.search, q?.minSeverity, q?.by, q?.measure, q?.field]
}

export function PanelView({ panel: p }: { panel: Panel }) {
  const range = useUi((s) => s.timeRange)
  const navigate = useNavigate()
  const [isTable, setTable] = useState(false)
  const q = p.question
  const count = useQuery({
    queryKey: [...DASHBOARDS, 'count', range, ...ask(p)],
    enabled: q !== undefined && p.look !== Look.EVENTS,
    queryFn: ({ signal }) => counts.run(signal, async () => {
      const after = since(range)
      const answer = await call(() => dashboards.count({
        question: q!,
        afterUnixNanos: after,
        limit: shownBy(p) || 1,
        overTime: p.look === Look.TIME,
        zoneMinutes: -new Date().getTimezoneOffset(),
      }, { signal, timeoutMs: WAIT_MS }), [Status.InvalidArgument])
      return { after, answer }
    }),
    ...FRESH,
    placeholderData: (before, last) => (JSON.stringify(last?.queryKey.slice(3)) === JSON.stringify(ask(p)) ? before : undefined),
  })
  const events = useQuery({
    queryKey: [...DASHBOARDS, 'events', range, q?.search, shownBy(p)],
    enabled: p.look === Look.EVENTS,
    queryFn: ({ signal }) => counts.run(signal, () => call(() => hub.searchEvents({ query: q?.search ?? '', limit: shownBy(p), afterUnixNanos: since(range) }, { signal, timeoutMs: WAIT_MS }), [Status.InvalidArgument])),
    ...FRESH,
  })
  const asked = p.look === Look.EVENTS ? events : count
  const answer = count.data?.answer

  const download = () => {
    if (answer === undefined) return
    const url = URL.createObjectURL(new Blob(['\ufeff', csv(rowsOf(p, answer))], { type: 'text/csv' }))
    Object.assign(document.createElement('a'), { href: url, download: fileName(p.title) }).click()
    URL.revokeObjectURL(url)
  }

  return (
    <Card withBorder h="100%" component="section" aria-label={p.title} aria-busy={asked.isFetching}>
      <Group justify="space-between" wrap="nowrap" gap="xs" mih={28}>
        {p.look === Look.NUMBER ? <Text size="sm" c="dimmed" component="h2" style={{ wordBreak: 'break-word' }}>{p.title}</Text> : <Title order={2} size="h4" style={{ wordBreak: 'break-word' }}>{p.title}</Title>}
        <Group gap={4} wrap="nowrap">
          {asked.isFetching && !asked.isPending && <Loader size="xs" aria-label="Refreshing" />}
          <Menu position="bottom-end">
            <Menu.Target>
              <ActionIcon variant="subtle" color="gray" aria-label={`Actions for ${p.title}`}><IconDotsVertical size={16} aria-hidden /></ActionIcon>
            </Menu.Target>
            <Menu.Dropdown>
              {p.look === Look.TIME && <Menu.Item leftSection={isTable ? <IconChartBar size={16} aria-hidden /> : <IconTable size={16} aria-hidden />} onClick={() => setTable(!isTable)}>{isTable ? 'Show as a chart' : 'Show as a table'}</Menu.Item>}
              {q?.subject === Subject.ALERTS
                ? <Menu.Item leftSection={<IconSearch size={16} aria-hidden />} onClick={() => void navigate({ to: '/alerts', search: { level: q.minSeverity } })}>Open the alerts</Menu.Item>
                : <Menu.Item leftSection={<IconSearch size={16} aria-hidden />} onClick={() => void navigate({ to: '/search', search: { q: q?.search || 'level >= info' } })}>Open in Search</Menu.Item>}
              {p.look !== Look.EVENTS && <Menu.Item disabled={answer === undefined} leftSection={<IconDownload size={16} aria-hidden />} onClick={download}>Download as CSV</Menu.Item>}
            </Menu.Dropdown>
          </Menu>
        </Group>
      </Group>
      {asked.isPending ? (
        <Group gap="xs" mt="xs"><Loader size="xs" /><Text>Counting…</Text></Group>
      ) : asked.isError ? (
        <Alert color="red" mt="xs" title="This could not be counted">{asked.error.message}</Alert>
      ) : p.look === Look.EVENTS ? (
        events.data && (
          <>
            {events.data.events.length === 0 ? <Nothing isStopped={events.data.outOfTime} /> : <EventTable events={events.data.events} />}
            {shortfall(events.data).map((text) => <Text key={text} size="xs" c="dimmed" mt={4}>{text}</Text>)}
          </>
        )
      ) : (
        answer && q && count.data && (
          <Box mt="xs" {...(count.isPlaceholderData && { opacity: 0.6 })}>
            <Answer panel={p} question={q} answer={answer} isTable={isTable} />
            {remarks(q, answer, count.data.after, time, (n) => n.toLocaleString()).map((text) => <Text key={text} size="xs" c="dimmed" mt={4} style={{ wordBreak: 'break-word' }}>{text}</Text>)}
          </Box>
        )
      )}
    </Card>
  )
}

function Nothing({ isStopped = false }: { isStopped?: boolean }) {
  return <Text size="sm" c="dimmed" mt="xs">{isStopped ? 'Nothing was found before the hub stopped looking, which it does after a few seconds.' : 'Nothing in this time range.'}</Text>
}

interface AnswerProps {
  panel: Panel
  question: Question
  answer: CountResponse
  isTable: boolean
}

function Answer({ panel: p, question: q, answer: r, isTable }: AnswerProps) {
  const [given, setGiven] = useState<ReadonlyMap<string, number>>(new Map())
  if (p.look === Look.NUMBER) return <Text fw={600} size="xl">{figure(isOfNothing(q, r) ? NaN : (r.total?.number ?? 0), q)}</Text>
  if ((r.total?.count ?? 0) === 0) return <Nothing />
  if (p.look === Look.TOP) return <Largest question={q} answer={r} />
  const drawn = series(q, r, given)
  // Kept for when it is asked for again, so that nothing changes its colour.
  if (drawn.given !== given) setGiven(drawn.given)

  return (
    <>
      {isTable ? <Steps panel={p} answer={r} /> : (
        <TimeChart
          title={p.title}
          lines={drawn.lines}
          isStacked={addsUp(q)}
          isBytes={isOfBytes(q)}
          first={Number(r.firstStepUnixNanos / 1_000_000n)}
          each={Number(r.stepNanos / 1_000_000n)}
          count={r.total?.steps.length ?? 0}
          short={(n) => short(n, q)}
          figure={(n) => figure(n, q)}
        />
      )}
      {/* Those that add up have the rest drawn as all others. */}
      {!addsUp(q) && <Unseen question={q} answer={r} />}
    </>
  )
}

/** Says how many groups there are beyond those shown. */
function Unseen({ question, answer }: { question: Question; answer: CountResponse }) {
  const text = unseen(question, answer, (n) => n.toLocaleString())
  return text === undefined ? null : <Text size="xs" c="dimmed" mt={4}>{text}</Text>
}

/** The groups with the largest numbers, each with a bar as long as its number is large. */
function Largest({ question: q, answer: r }: { question: Question; answer: CountResponse }) {
  const most = Math.max(...r.groups.map((g) => g.number), 0)
  if (r.groups.length === 0) return <Text size="sm" c="dimmed">None of them has {q.by}.</Text>

  return (
    <>
      <Table layout="fixed" withRowBorders={false} verticalSpacing={4} horizontalSpacing={0}>
        <Table.Thead>
          <Table.Tr>
            <Table.Th><Text size="xs" c="dimmed">{q.by}</Text></Table.Th>
            <Table.Th w={96} ta="right"><Text size="xs" c="dimmed" style={{ wordBreak: 'break-word' }}>{measured(q)}</Text></Table.Th>
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {r.groups.map((g) => (
            <Table.Tr key={g.value}>
              <Table.Td>
                <Name question={q} group={g} />
                <Box h={6} mt={2} w={`${most > 0 ? Math.max(0, (g.number / most) * 100) : 0}%`} miw={2} bg="var(--color-series-1)" bdrs="0 3px 3px 0" aria-hidden />
              </Table.Td>
              <Table.Td ta="right"><Text size="sm" style={{ fontVariantNumeric: 'tabular-nums' }}>{figure(g.number, q)}</Text></Table.Td>
            </Table.Tr>
          ))}
        </Table.Tbody>
      </Table>
      <Unseen question={q} answer={r} />
    </>
  )
}

function Name({ question: q, group: g }: { question: Question; group: Tally }) {
  const [name, way] = [groupName(q, g), wayTo(q, g)]
  const look = { size: 'sm', truncate: true, title: name === g.value ? name : `${name} (${g.value})` } as const
  if (way === undefined) return <Text {...look}>{name}</Text>
  if (way.to === 'rule') return <TextLink to="/rules/$id" params={{ id: way.id }} {...look}>{name}</TextLink>
  if (way.to === 'technique') return <TextLink to="/alerts" search={{ technique: way.id }} {...look}>{name}</TextLink>
  return <TextLink to="/search" search={{ q: way.q }} {...look}>{name}</TextLink>
}

/** What a chart over time draws, as numbers. The latest first. */
function Steps({ panel: p, answer: r }: { panel: Panel; answer: CountResponse }) {
  const [head, ...rows] = rowsOf(p, r)
  const q = p.question
  if (head === undefined || q === undefined) return null

  return (
    <Table.ScrollContainer minWidth={120 + 90 * head.length} maxHeight={320}>
      <Table stickyHeader>
        <Table.Thead>
          <Table.Tr>{head.map((h, i) => <Table.Th key={i} {...(i > 0 && { ta: 'right' as const })}>{i === 0 ? 'From' : h}</Table.Th>)}</Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {rows.reverse().map(([from, ...values]) => (
            <Table.Tr key={from}>
              <Table.Td><Text size="sm">{new Date(String(from)).toLocaleString()}</Text></Table.Td>
              {values.map((n, i) => <Table.Td key={i} ta="right"><Text size="sm" style={{ fontVariantNumeric: 'tabular-nums' }}>{figure(Number(n), q)}</Text></Table.Td>)}
            </Table.Tr>
          ))}
        </Table.Tbody>
      </Table>
    </Table.ScrollContainer>
  )
}
