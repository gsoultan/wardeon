// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// One check: why it matters, what to do, how each host does in it, and who
// decided to live with what it finds.

import { Code as Status } from '@connectrpc/connect'
import { ActionIcon, Alert, Breadcrumbs, Group, Loader, Menu, Stack, Table, Text, Title } from '@mantine/core'
import { IconDotsVertical, IconShieldCheck, IconTrash } from '@tabler/icons-react'
import { useQuery } from '@tanstack/react-query'
import { useParams } from '@tanstack/react-router'
import { useState } from 'react'
import { RiskDialog, type Task } from '../components/RiskDialog'
import { Severity } from '../components/Severity'
import { TextLink } from '../components/TextLink'
import { Role } from '../gen/wardeon/v1/access_pb'
import { CheckState, type AcceptedRisk, type Check, type CheckResult } from '../gen/wardeon/v1/configuration_pb'
import { CONFIGURATION, lines, RESULT, spread } from '../lib/configuration'
import { ago, time } from '../lib/format'
import { call, configuration } from '../lib/hub'
import { sessionQuery } from '../queryClient'

export default function ConfigurationDetail() {
  const { check: id } = useParams({ from: '/configuration/$check' })
  const [task, setTask] = useState<Task | null>(null)
  const mayChange = useQuery(sessionQuery).data?.session?.role === Role.ADMIN
  const act = mayChange ? setTask : undefined
  const one = useQuery({
    queryKey: [...CONFIGURATION, 'one', id],
    queryFn: ({ signal }) => call(() => configuration.getCheck({ id }, { signal, timeoutMs: 10_000 }), [Status.InvalidArgument]),
    refetchInterval: 60_000,
  })

  return (
    <Stack gap="lg">
      <Breadcrumbs>
        <TextLink to="/configuration" size="sm">Configuration</TextLink>
        <Text size="sm" c="dimmed">Details</Text>
      </Breadcrumbs>
      {one.isPending ? (
        <Group gap="xs"><Loader size="xs" /><Text>Loading the check…</Text></Group>
      ) : one.isError ? (
        <Alert color="red" title="The check could not be loaded">{one.error.message}</Alert>
      ) : one.data.check === undefined ? (
        <Alert color="gray" title="No such check">This version of Wardeon does not have it, or it was in a file of your own that is gone.</Alert>
      ) : (
        <>
          <Head c={one.data.check} />
          {one.data.partial && <Alert color="yellow" title="Not every host was looked at">The hub stopped after a few seconds, so it may fail on more.</Alert>}
          <Stack gap="xs">
            <Title order={2} size="h4">How each host does</Title>
            {one.data.results.length === 0 ? (
              <Alert color="gray" title="No hosts">No host has told something this check is about.</Alert>
            ) : (
              <>
                {one.data.total > one.data.results.length && <Text size="sm" c="dimmed">The first {one.data.results.length} of {one.data.total.toLocaleString()}.</Text>}
                <Places check={one.data.check} all={one.data.results} act={act} />
              </>
            )}
          </Stack>
          {one.data.accepted.length > 0 && (
            <Stack gap="xs">
              <Title order={2} size="h4">Where the risk is accepted</Title>
              <Risks check={one.data.check} all={one.data.accepted} act={act} />
            </Stack>
          )}
        </>
      )}
      <RiskDialog task={task} close={() => setTask(null)} />
    </Stack>
  )
}

function Head({ c }: { c: Check }) {
  return (
    <Stack gap="xs">
      <Group gap="xs">
        <Severity level={c.severity} />
        <Text size="sm" c="dimmed">{[c.area, ...(c.controls.length > 0 ? [`NIST SP 800-53 ${c.controls.join(', ')}`] : [])].join(', ')}</Text>
      </Group>
      <Title order={1} style={{ wordBreak: 'break-word' }}>{c.title}</Title>
      <Text style={{ wordBreak: 'break-word' }}>{c.why}</Text>
      <Title order={2} size="h4">What to do</Title>
      <Text style={{ whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>{c.fix}</Text>
      <Text size="sm">{spread(c)}</Text>
    </Stack>
  )
}

interface PlacesProps {
  check: Check
  all: readonly CheckResult[]
  act: ((t: Task) => void) | undefined
}

function Places({ check, all, act }: PlacesProps) {
  return (
    <Table.ScrollContainer minWidth={760}>
      <Table highlightOnHover>
        <Table.Thead>
          <Table.Tr>
            <Table.Th w="28%">Host</Table.Th>
            <Table.Th>Result</Table.Th>
            <Table.Th w="50%">What was found</Table.Th>
            {act && <Table.Th w={40} aria-label="Actions" />}
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {all.map((r) => (
            <Table.Tr key={r.host}>
              <Table.Td><TextLink to="/configuration" search={{ host: r.host }} size="sm" style={{ wordBreak: 'break-all' }}>{r.host}</TextLink></Table.Td>
              <Table.Td><Text size="sm" {...(r.state === CheckState.FAILED && { c: 'red' })}>{RESULT[r.state]}</Text></Table.Td>
              <Table.Td>{lines(r).map((t, i) => <Text key={i} size="sm" style={{ wordBreak: 'break-word' }}>{t}</Text>)}</Table.Td>
              {act && (
                <Table.Td>
                  {r.state === CheckState.FAILED && (
                    <Menu position="bottom-end">
                      <Menu.Target>
                        <ActionIcon variant="subtle" color="gray" aria-label={`Actions for ${r.host}`}><IconDotsVertical size={16} aria-hidden /></ActionIcon>
                      </Menu.Target>
                      <Menu.Dropdown>
                        <Menu.Item leftSection={<IconShieldCheck size={16} aria-hidden />} onClick={() => act({ do: 'accept', check, host: r.host })}>Accept the risk</Menu.Item>
                      </Menu.Dropdown>
                    </Menu>
                  )}
                </Table.Td>
              )}
            </Table.Tr>
          ))}
        </Table.Tbody>
      </Table>
    </Table.ScrollContainer>
  )
}

interface RisksProps {
  check: Check
  all: readonly AcceptedRisk[]
  act: ((t: Task) => void) | undefined
}

function Risks({ check, all, act }: RisksProps) {
  return (
    <Table.ScrollContainer minWidth={760}>
      <Table highlightOnHover>
        <Table.Thead>
          <Table.Tr>
            <Table.Th w="28%">Host</Table.Th>
            <Table.Th>Why</Table.Th>
            {act && <Table.Th w={40} aria-label="Actions" />}
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {all.map((r) => {
            const where = r.host === '' ? 'Every host' : r.host
            return (
              <Table.Tr key={String(r.id)}>
                <Table.Td>{r.host === '' ? <Text size="sm">{where}</Text> : <TextLink to="/configuration" search={{ host: r.host }} size="sm" style={{ wordBreak: 'break-all' }}>{where}</TextLink>}</Table.Td>
                <Table.Td>
                  <Text size="sm" style={{ whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>{r.reason}</Text>
                  <Text size="sm" c="dimmed" title={time(r.createdUnixNanos)}>Accepted by {r.by}, {ago(r.createdUnixNanos)}</Text>
                </Table.Td>
                {act && (
                  <Table.Td>
                    <Menu position="bottom-end">
                      <Menu.Target>
                        <ActionIcon variant="subtle" color="gray" aria-label={`Actions for the risk accepted on ${where.toLowerCase()}`}><IconDotsVertical size={16} aria-hidden /></ActionIcon>
                      </Menu.Target>
                      <Menu.Dropdown>
                        <Menu.Item color="red" leftSection={<IconTrash size={16} aria-hidden />} onClick={() => act({ do: 'remove', check, risk: r })}>No longer accept it</Menu.Item>
                      </Menu.Dropdown>
                    </Menu>
                  </Table.Td>
                )}
              </Table.Tr>
            )
          })}
        </Table.Tbody>
      </Table>
    </Table.ScrollContainer>
  )
}
