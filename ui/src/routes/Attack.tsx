// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// The map of MITRE ATT&CK: which techniques the rules look for, and which of
// them alerts told of.

import { Alert, Anchor, Badge, Group, Loader, Modal, Paper, SegmentedControl, Stack, Table, Text, Title, UnstyledButton } from '@mantine/core'
import { useQuery } from '@tanstack/react-query'
import { useNavigate, useSearch } from '@tanstack/react-router'
import { useState } from 'react'
import { TextLink } from '../components/TextLink'
import type { Technique } from '../gen/wardeon/v1/detection_pb'
import { columns, covered, nameOf, pageOf, partsOf, TACTICS, titleOf, watching, wholeOf, type Cell, type Only } from '../lib/attack'
import { ago, count, SEVERITY, since, time } from '../lib/format'
import { call, detection } from '../lib/hub'
import { useUi } from '../store/ui'

const ONLY: { value: Only; label: string }[] = [
  { value: 'all', label: 'All' },
  { value: 'watched', label: 'With a rule' },
  { value: 'blind', label: 'Without a rule' },
  { value: 'seen', label: 'With alerts' },
]

const NONE: Record<Only, { title: string; text: string }> = {
  all: { title: 'Nothing to show', text: 'This console knows no techniques.' },
  watched: { title: 'No rule runs that names a technique', text: 'Turn rules on, and what they look for appears here.' },
  blind: { title: 'Every technique has a rule', text: 'One without a rule that runs appears here.' },
  seen: { title: 'No alerts in this time range', text: 'A technique appears here when an alert tells of it.' },
}

const WIDTH = 180

export default function Attack() {
  const range = useUi((s) => s.timeRange)
  const { technique } = useSearch({ from: '/attack' })
  const navigate = useNavigate()
  const [only, setOnly] = useState<Only>('all')
  const map = useQuery({
    queryKey: ['detection', 'coverage', range],
    queryFn: ({ signal }) => call(() => detection.getCoverage({ afterUnixNanos: since(range) }, { signal, timeoutMs: 10_000 })),
    refetchInterval: 60_000,
    placeholderData: (before) => before,
  })
  const found = map.data?.techniques ?? []
  const open = (id: string | undefined) => void navigate({ to: '/attack', search: id === undefined ? {} : { technique: id }, resetScroll: false })
  const shown = columns(found, only)
  const [watched, all] = covered(found)

  return (
    <Stack gap="lg">
      <Group justify="space-between">
        <Title order={1}>ATT&amp;CK map</Title>
        <Group gap="xs">
          {map.isFetching && <Loader size="xs" aria-label="Refreshing" />}
          <SegmentedControl aria-label="Which techniques" size="xs" value={only} onChange={(v) => setOnly(v as Only)} data={ONLY} />
        </Group>
      </Group>
      {map.isPending ? (
        <Group gap="xs"><Loader size="xs" /><Text>Loading the map…</Text></Group>
      ) : map.isError ? (
        <Alert color="red" title="The map could not be loaded">{map.error.message}</Alert>
      ) : (
        <>
          <Text size="sm" c="dimmed">Rules that run look for {watched} of the {all} techniques MITRE knows attackers use, each under what it is used for. One with a rule is not caught in every form. Alerts are those of the time range, without false alarms.</Text>
          {!map.isPlaceholderData && map.data.afterUnixNanos > since(range) + 60_000_000_000n && <Alert color="yellow" title="Not every alert is counted">There are too many in this time range, so only those since {time(map.data.afterUnixNanos)} are.</Alert>}
          {shown.length === 0 ? (
            <Alert color="gray" title={NONE[only].title}>{NONE[only].text}</Alert>
          ) : (
            <Table.ScrollContainer minWidth={shown.length * (WIDTH + 10)}>
              <Group align="flex-start" gap="xs" wrap="nowrap">
                {shown.map((c) => (
                  <Stack key={c.id} gap={4} w={WIDTH} style={{ flexShrink: 0 }} component="section" aria-label={c.name}>
                    <Title order={2} size="h6">{c.name}</Title>
                    <Text size="xs" c="dimmed">{count(c.cells.length, 'technique')}</Text>
                    {c.cells.map((t) => <Square key={t.id} cell={t} open={open} />)}
                  </Stack>
                ))}
              </Group>
            </Table.ScrollContainer>
          )}
          <Text size="xs" c="dimmed">MITRE ATT&amp;CK 20.2. © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.</Text>
          <Modal opened={technique !== undefined} onClose={() => open(undefined)} title={technique && titleOf(technique)} size="lg">
            {technique !== undefined && <One id={technique} found={found} />}
          </Modal>
        </>
      )}
    </Stack>
  )
}

/** One technique on the map: filled if a rule looks for it. */
function Square({ cell: { id, found: t }, open }: { cell: Cell; open: (id: string) => void }) {
  const alerts = t?.alerts ?? 0

  return (
    <UnstyledButton onClick={() => open(id)}>
      <Paper withBorder p={6} {...((t?.running ?? 0) > 0 && { bg: 'var(--mantine-color-teal-light)' })}>
        <Text size="xs" fw={500} style={{ wordBreak: 'break-word' }}>{nameOf(id) || id}</Text>
        <Text size="xs" c="dimmed">{watching(t)}</Text>
        {alerts > 0 && t && <Badge size="sm" variant="light" tt="none" color={SEVERITY[t.severity].color}>{count(alerts, 'alert')}</Badge>}
      </Paper>
    </UnstyledButton>
  )
}

/** What is known of one technique, and where to go on. */
function One({ id, found }: { id: string; found: readonly Technique[] }) {
  const t = found.find((f) => f.id === id)
  const under = TACTICS.filter((c) => c.techniques.includes(wholeOf(id))).map((c) => c.name)
  const parts = partsOf(found, id)

  return (
    <Stack gap="md">
      <Text>{under.length > 0 ? `Attackers use it for: ${under.join(', ').toLowerCase()}.` : 'The ATT&CK this console knows does not list it. It may have another number there.'} <Anchor href={pageOf(id)} target="_blank" rel="noreferrer">What MITRE says of it</Anchor></Text>
      <Table.ScrollContainer minWidth={420}>
        <Table highlightOnHover>
          <Table.Thead>
            <Table.Tr>
              <Table.Th>Technique</Table.Th>
              <Table.Th>Looked for by</Table.Th>
              <Table.Th>Alerts</Table.Th>
            </Table.Tr>
          </Table.Thead>
          <Table.Tbody>
            {[{ id, t }, ...parts.map((p) => ({ id: p.id, t: p }))].map((row) => (
              <Table.Tr key={row.id}>
                <Table.Td><Text size="sm" ff="monospace">{row.id}</Text></Table.Td>
                <Table.Td>{(row.t?.running ?? 0) + (row.t?.idle ?? 0) === 0 ? <Text size="sm" c="dimmed">{watching(row.t)}</Text> : <TextLink to="/rules" search={{ q: row.id }} size="sm">{watching(row.t)}</TextLink>}</Table.Td>
                <Table.Td>
                  {(row.t?.alerts ?? 0) === 0 ? <Text size="sm">0</Text> : <TextLink to="/alerts" search={{ technique: row.id }} size="sm">{row.t?.alerts.toLocaleString()}</TextLink>}
                  {row.t !== undefined && row.t.lastUnixNanos !== 0n && <Text size="sm" c="dimmed" title={time(row.t.lastUnixNanos)}>{ago(row.t.lastUnixNanos)}</Text>}
                </Table.Td>
              </Table.Tr>
            ))}
          </Table.Tbody>
        </Table>
      </Table.ScrollContainer>
    </Stack>
  )
}
