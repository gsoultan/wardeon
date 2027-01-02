// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// One rule: what it looks for, whether it runs, and its text.

import { Code as Status } from '@connectrpc/connect'
import { Alert, Badge, Breadcrumbs, Button, Card, Code, Group, List, Loader, Modal, SimpleGrid, Stack, Table, Text, Title } from '@mantine/core'
import { notifications } from '@mantine/notifications'
import { IconCopy, IconPencil, IconPlayerPause, IconPlayerPlay, IconTrash } from '@tabler/icons-react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useNavigate, useParams } from '@tanstack/react-router'
import { useState } from 'react'
import { Severity } from '../components/Severity'
import { Techniques } from '../components/Techniques'
import { TextLink } from '../components/TextLink'
import { Role } from '../gen/wardeon/v1/access_pb'
import { RuleState, type Rule } from '../gen/wardeon/v1/detection_pb'
import type { GetRuleResponse } from '../gen/wardeon/v1/rule_pb'
import { ago, sentence, time } from '../lib/format'
import { call, rules } from '../lib/hub'
import { techniques } from '../lib/incidents'
import { afresh, CHANGE_MS, oneOf, RULES, STATE, tests } from '../lib/rules'
import { sessionQuery } from '../queryClient'

export default function RuleDetail() {
  const { id } = useParams({ from: '/rules/$id' })
  const one = useQuery({
    queryKey: [...RULES, 'one', id],
    queryFn: ({ signal }) => call(() => rules.getRule({ id }, { signal, timeoutMs: 10_000 }), [Status.NotFound]),
    refetchInterval: 60_000,
  })

  return (
    <Stack gap="lg">
      <Breadcrumbs>
        <TextLink to="/rules" size="sm">Rules</TextLink>
        <Text size="sm" c="dimmed">Details</Text>
      </Breadcrumbs>
      {one.isPending ? (
        <Group gap="xs"><Loader size="xs" /><Text>Loading the rule…</Text></Group>
      ) : one.isError ? (
        <Alert color="red" title="The rule could not be loaded">{one.error.message}</Alert>
      ) : one.data.rule === undefined ? (
        <Alert color="gray" title="No such rule">It may have been removed since.</Alert>
      ) : (
        <Details key={id} all={one.data} rule={one.data.rule} />
      )}
    </Stack>
  )
}

function Details({ all, rule: r }: { all: GetRuleResponse; rule: Rule }) {
  const mayChange = useQuery(sessionQuery).data?.session?.role === Role.ADMIN
  const attack = techniques(r.tags)
  const others = r.tags.filter((t) => !t.startsWith('attack.t'))

  return (
    <>
      <Stack gap="xs">
        <Group gap="xs">
          <Severity level={r.severity} />
          <Badge variant="light" miw="max-content" color={STATE[r.state].color}>{STATE[r.state].label}</Badge>
          {all.switchedUnixNanos !== 0n && <Text size="sm" c="dimmed" title={time(all.switchedUnixNanos)}>Turned {r.state === RuleState.OFF ? 'off' : 'on'} by {all.switchedBy}, {ago(all.switchedUnixNanos)}</Text>}
        </Group>
        <Title order={1} style={{ wordBreak: 'break-word' }}>{r.title || r.id}</Title>
        <Text style={{ whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>{r.description}</Text>
        {r.reason !== '' && <Alert color="red" title="It does not run" style={{ wordBreak: 'break-word' }}>{sentence(r.reason)}</Alert>}
        {r.state === RuleState.RUNNING && !r.raises && <Text size="sm" c="dimmed">Raises no alert itself; other rules build on it.</Text>}
        {mayChange && <Work rule={r} hasText={all.text !== ''} />}
      </Stack>
      <SimpleGrid cols={{ base: 1, lg: 2 }}>
        <Card withBorder>
          <Title order={2} size="h4">What it is</Title>
          <Table layout="fixed" withRowBorders={false} verticalSpacing={4} mt="xs">
            <Table.Tbody>
              <Line name="From">
                <Text size="sm" style={{ wordBreak: 'break-all' }}>{r.origin}{r.replaces !== '' && `, in place of ${oneOf(r.replaces)}`}</Text>
                {all.changedUnixNanos !== 0n && <Text size="sm" c="dimmed" title={time(all.changedUnixNanos)}>Written by {all.by}, {ago(all.changedUnixNanos)}</Text>}
              </Line>
              <Line name="Id"><Text size="sm" ff="monospace" style={{ wordBreak: 'break-all' }}>{r.id}</Text></Line>
              <Line name="Tests passed"><Text size="sm">{tests(r)}</Text></Line>
              {attack.length > 0 && <Line name="MITRE ATT&CK"><Techniques ids={attack} /></Line>}
              {others.length > 0 && <Line name="Tags"><Text size="sm" style={{ wordBreak: 'break-word' }}>{others.join(', ')}</Text></Line>}
            </Table.Tbody>
          </Table>
        </Card>
        <Card withBorder>
          <Title order={2} size="h4">What else may cause it</Title>
          {r.falsePositives.length === 0 ? <Text size="sm" c="dimmed" mt="xs">Its author knew of nothing.</Text> : <List size="sm" mt="xs">{r.falsePositives.map((f) => <List.Item key={f}>{f}</List.Item>)}</List>}
          {all.followedBy.length > 0 && (
            <>
              <Text size="sm" fw={500} mt="sm">Rules that count what it matches</Text>
              <List size="sm">{all.followedBy.map((t) => <List.Item key={t}>{t}</List.Item>)}</List>
            </>
          )}
        </Card>
      </SimpleGrid>
      <Stack gap="xs">
        <Title order={2} size="h4">Its text</Title>
        {all.text === '' ? <Alert color="gray" title="The text is gone">The file it was read from is not in the folder any more.</Alert> : <Code block style={{ whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>{all.text}</Code>}
      </Stack>
    </>
  )
}

function Line({ name, children }: { name: string; children: React.ReactNode }) {
  return (
    <Table.Tr>
      <Table.Th w="36%" scope="row"><Text size="sm" c="dimmed">{name}</Text></Table.Th>
      <Table.Td>{children}</Table.Td>
    </Table.Tr>
  )
}

/** What an administrator can do about the rule. */
function Work({ rule: r, hasText }: { rule: Rule; hasText: boolean }) {
  const client = useQueryClient()
  const navigate = useNavigate()
  const [isRemoving, setRemoving] = useState(false)
  const isOff = r.state === RuleState.OFF
  const turn = useMutation({
    mutationFn: () => call(() => rules.switchRule({ id: r.id, on: isOff }, { timeoutMs: CHANGE_MS }), [Status.InvalidArgument]),
    onSuccess: () => afresh(client),
  })
  const remove = useMutation({
    mutationFn: () => call(() => rules.removeRule({ id: r.id }, { timeoutMs: CHANGE_MS }), [Status.InvalidArgument]),
    onSuccess: async () => {
      notifications.show({ title: 'The rule is removed', message: r.replaces === '' ? 'The alerts it raised stay.' : sentence(`${oneOf(r.replaces)} is in its place again`) })
      setRemoving(false)
      if (r.replaces === '') await navigate({ to: '/rules' })
      await afresh(client)
    },
  })

  const stop = () => {
    setRemoving(false)
    remove.reset()
  }

  return (
    <>
      {turn.isError && <Alert color="red" title={isOff ? 'It is not turned on' : 'It is not turned off'} role="alert" withCloseButton closeButtonLabel="Dismiss" onClose={turn.reset}>{turn.error.message}</Alert>}
      <Group gap="xs">
        <Button disabled={!hasText} leftSection={<IconPencil size={16} aria-hidden />} onClick={() => void navigate({ to: '/rules/$id/change', params: { id: r.id } })}>Change</Button>
        <Button variant="default" leftSection={isOff ? <IconPlayerPlay size={16} aria-hidden /> : <IconPlayerPause size={16} aria-hidden />} loading={turn.isPending} onClick={() => turn.mutate()}>{isOff ? 'Turn on' : 'Turn off'}</Button>
        <Button variant="default" disabled={!hasText} leftSection={<IconCopy size={16} aria-hidden />} onClick={() => void navigate({ to: '/rules/new', search: { from: r.id } })}>Add another from it</Button>
        {r.own && <Button variant="default" leftSection={<IconTrash size={16} aria-hidden />} onClick={() => setRemoving(true)}>Remove</Button>}
      </Group>
      <Modal opened={isRemoving} onClose={stop} title="Remove a rule" size="lg">
        <Stack gap="md">
          <Text fw={600} style={{ wordBreak: 'break-word' }}>{r.title || r.id}</Text>
          <Text>{r.replaces === '' ? 'What only this rule looks for raises no alert any more. The alerts it raised stay.' : `${sentence(`${oneOf(r.replaces)} runs in its place again`)} What was written here is gone.`}</Text>
          {remove.isError && <Alert color="red" title="The rule is not removed" role="alert">{remove.error.message}</Alert>}
          <Group justify="flex-end">
            <Button variant="default" onClick={stop}>Cancel</Button>
            <Button color="red" loading={remove.isPending} onClick={() => remove.mutate()}>Remove the rule</Button>
          </Group>
        </Stack>
      </Modal>
    </>
  )
}
