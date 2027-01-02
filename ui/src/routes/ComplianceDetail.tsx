// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// One framework: each requirement, and what speaks for and against it.

import { Code as Status } from '@connectrpc/connect'
import { Alert, Anchor, Badge, Breadcrumbs, Button, Group, Loader, SegmentedControl, Stack, Table, Text, TextInput, Title } from '@mantine/core'
import { IconPrinter } from '@tabler/icons-react'
import { useQuery } from '@tanstack/react-query'
import { useNavigate, useParams, useSearch } from '@tanstack/react-router'
import { Techniques } from '../components/Techniques'
import { TextLink } from '../components/TextLink'
import { UntoldHosts } from '../components/UntoldHosts'
import { Holding, type Framework, type GetFrameworkResponse, type Requirement, type RuleEvidence } from '../gen/wardeon/v1/compliance_pb'
import { areas, COMPLIANCE, HOLDING, hosts, named, sorted, standing, watched, type FrameworkChoice, type Only } from '../lib/compliance'
import { ago, count, LAST, since, time } from '../lib/format'
import { call, compliance } from '../lib/hub'
import { MAX_FILTER } from '../lib/inventory'
import { usePaper } from '../lib/usePaper'
import { useTyped } from '../lib/useTyped'
import { useUi } from '../store/ui'

const ONLY: { value: Only | 'all'; label: string }[] = [
  { value: 'all', label: 'All' },
  { value: 'fails', label: 'Fail' },
  { value: 'unknown', label: 'Not known' },
  { value: 'holds', label: 'Hold' },
]

/** The same on paper. */
const ONLY_PRINTED: Record<Only, string> = { fails: 'fail', unknown: 'are not known', holds: 'hold' }

export default function ComplianceDetail() {
  const { id } = useParams({ from: '/compliance/$id' })
  const { q = '' } = useSearch({ from: '/compliance/$id' })
  const navigate = useNavigate()
  const range = useUi((s) => s.timeRange)
  // What is undefined is left out of the address.
  const go = (change: { [K in keyof FrameworkChoice]: FrameworkChoice[K] | undefined }) => void navigate({ to: '/compliance/$id', params: { id }, search: (old) => ({ ...old, ...change }) as FrameworkChoice, replace: true, resetScroll: false })
  const [typed, type] = useTyped(q, (text) => go({ q: text === '' ? undefined : text }))
  const one = useQuery({
    queryKey: [...COMPLIANCE, 'one', id, q, range],
    queryFn: ({ signal }) => call(() => compliance.getFramework({ id, filter: q, afterUnixNanos: since(range) }, { signal, timeoutMs: 10_000 }), [Status.InvalidArgument]),
    refetchInterval: 60_000,
    // Of the same one, while other hosts or another time range are asked for.
    placeholderData: (before, query) => (query?.queryKey[2] === id ? before : undefined),
  })
  const framework = one.data?.framework

  return (
    <Stack gap="lg">
      <Breadcrumbs>
        <TextLink to="/compliance" search={q === '' ? {} : { q }} size="sm">Compliance</TextLink>
        <Text size="sm" c="dimmed">Details</Text>
      </Breadcrumbs>
      {one.isSuccess && framework !== undefined && <Head key={id} all={one.data} framework={framework} isOld={one.isPlaceholderData} />}
      {/* In one place whatever the hub answers, so that nobody loses it while typing. */}
      {(framework !== undefined || !one.isSuccess) && (
        <TextInput
          className="no-print"
          label="Filter"
          placeholder="Part of the name of a host"
          maxLength={MAX_FILTER}
          value={typed}
          onChange={(e) => type(e.currentTarget.value)}
        />
      )}
      {one.isPending ? (
        <Group gap="xs"><Loader size="xs" /><Text>Loading the framework…</Text></Group>
      ) : one.isError ? (
        <Alert color="red" title="The framework could not be loaded">{one.error.message}</Alert>
      ) : framework === undefined ? (
        <Alert color="gray" title="No such framework">It may have been taken out of the folder of the hub since.</Alert>
      ) : (
        <Requirements all={one.data} isFetching={one.isFetching} go={go} />
      )}
    </Stack>
  )
}

/** Whether a query is for what is printed. */
function isShown({ queryKey: [of, what] }: { queryKey: readonly unknown[] }) {
  return of === COMPLIANCE[0] && what === 'one'
}

function Head({ all, framework: f, isOld }: { all: GetFrameworkResponse; framework: Framework; isOld: boolean }) {
  const { q = '', only } = useSearch({ from: '/compliance/$id' })
  const range = useUi((s) => s.timeRange)
  const known = usePaper(isShown)

  return (
    <Stack gap="xs">
      <Title order={1} style={{ wordBreak: 'break-word' }}>{f.name}</Title>
      <Text style={{ wordBreak: 'break-word' }}>{f.about} <Anchor href={f.source} target="_blank" rel="noreferrer">Who wrote it, and its text</Anchor></Text>
      <Text>{standing(f)}</Text>
      <Text size="sm" c="dimmed">It asks for more than Wardeon can see, so nobody complies because everything here holds.</Text>
      {/* On the screen the time range is at the top of the console, and the filter below. */}
      <Text size="sm" c="dimmed" className="only-print">{count(all.hosts, 'host')}{q !== '' && ` with ${q} in the name`}. Alerts of {LAST[range].toLowerCase()}. As Wardeon knew it on {known?.toLocaleString()}.</Text>
      {only !== undefined && <Text size="sm" className="only-print">Only those requirements follow that {ONLY_PRINTED[only]}.</Text>}
      {isOld && <Text size="sm" className="only-print">Some of this was still being looked up, and may be of other hosts or another time range. Print it again.</Text>}
      <Group gap="xs" className="no-print">
        <Button variant="default" leftSection={<IconPrinter size={16} aria-hidden />} disabled={isOld} onClick={() => window.print()}>Print or save as PDF</Button>
      </Group>
    </Stack>
  )
}

function Requirements({ all, isFetching, go }: { all: GetFrameworkResponse; isFetching: boolean; go: (change: { only: Only | undefined }) => void }) {
  const { q = '', only } = useSearch({ from: '/compliance/$id' })
  const shown = areas(all.requirements, only)

  return (
    <>
      <Group gap="xs" className="no-print">
        <SegmentedControl aria-label="Which requirements" size="xs" value={only ?? 'all'} onChange={(v) => go({ only: v === 'all' ? undefined : (v as Only) })} data={ONLY} />
        {isFetching && <Loader size="xs" aria-label="Refreshing" />}
      </Group>
      {all.partial && <Alert color="yellow" title="Not everything was looked at">The hub stopped after a few seconds, so nothing is said to hold. Filter by part of a name to look at fewer hosts.</Alert>}
      {q !== '' && all.hosts + all.untold === 0 ? <Alert color="gray" title="No hosts match">Try part of a name, or clear the filter. Until then only what is so for all of Wardeon is known.</Alert> : <UntoldHosts hosts={all.hosts} untold={all.untold} names={all.untoldHosts} />}
      {shown.length === 0 && <Alert color="gray" title="No requirements are like this">Choose All to see every one.</Alert>}
      {shown.map((a) => (
        <Stack key={a.name} gap="xs" component="section" aria-label={a.name}>
          <Title order={2} size="h4">{a.name}</Title>
          <RequirementTable rows={a.all} />
        </Stack>
      ))}
    </>
  )
}

function RequirementTable({ rows }: { rows: readonly Requirement[] }) {
  return (
    <Table.ScrollContainer minWidth={760}>
      <Table layout="fixed" highlightOnHover>
        <Table.Thead>
          <Table.Tr>
            <Table.Th w={110}>State</Table.Th>
            <Table.Th w="36%">Requirement</Table.Th>
            <Table.Th>What Wardeon sees of it</Table.Th>
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {rows.map((r) => (
            <Table.Tr key={r.id} style={{ verticalAlign: 'top' }}>
              <Table.Td><Badge variant="light" miw="max-content" color={HOLDING[r.state].color}>{HOLDING[r.state].label}</Badge></Table.Td>
              <Table.Td>
                <Text size="sm" fw={500} style={{ wordBreak: 'break-word' }}>{r.id} {r.title}</Text>
                {r.yours !== '' && <Text size="sm" c="dimmed" style={{ wordBreak: 'break-word' }}>To show yourself: {r.yours}</Text>}
              </Table.Td>
              <Table.Td><Evidence of={r} /></Table.Td>
            </Table.Tr>
          ))}
        </Table.Tbody>
      </Table>
    </Table.ScrollContainer>
  )
}

/** What speaks for and against a requirement, what somebody has to look at first. */
function Evidence({ of: r }: { of: Requirement }) {
  const { open, good, none } = sorted(r.checks)

  return (
    <Stack gap={4} style={{ wordBreak: 'break-word' }}>
      {open.map((c) => (
        <Text key={c.id} size="sm"><TextLink to="/configuration/$check" params={{ check: c.id }} size="sm">{c.title}</TextLink>: {c.failed > 0 && <Text span inherit c="red">fails on {count(c.failed, 'host')}</Text>}{c.failed > 0 && hosts(c) !== '' && ', '}{hosts(c)}</Text>
      ))}
      {r.proofs.map((p) => <Text key={p.kind} size="sm" {...(p.state === Holding.FAILS && { c: 'red' })}>{p.found}</Text>)}
      {r.rules !== undefined && <Watched rules={r.rules} />}
      {good.length > 0 && <Text size="sm" c="dimmed">{count(good.length, 'check')} passed on every host {good.length === 1 ? 'it is' : 'they are'} about: {named(good)}</Text>}
      {none.length > 0 && <Text size="sm" c="dimmed">{count(none.length, 'check')} about none of these hosts</Text>}
    </Stack>
  )
}

/** The rules that look for what is against a requirement, and what they found. */
function Watched({ rules: w }: { rules: RuleEvidence }) {
  return (
    <>
      <Text size="sm" {...(w.state === Holding.FAILS && { c: 'red' })}>{watched(w)}{w.running > 0 && <>, {count(w.alerts, 'alert')} in the time range{w.lastUnixNanos !== 0n && <Text span inherit title={time(w.lastUnixNanos)}>, the last {ago(w.lastUnixNanos)}</Text>}</>}</Text>
      <Techniques ids={w.techniques} />
    </>
  )
}
