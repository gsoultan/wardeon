// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// Writing a rule: its text, a trial on what is stored already, and saving it.
// The events a trial finds are from hosts an attacker may control: text only.

import { Alert, Anchor, Button, Group, Modal, Select, Stack, Text, Textarea, Title } from '@mantine/core'
import { notifications } from '@mantine/notifications'
import { Code as Status } from '@connectrpc/connect'
import { useForm, useStore } from '@tanstack/react-form'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useBlocker, useNavigate } from '@tanstack/react-router'
import { RuleState } from '../gen/wardeon/v1/detection_pb'
import type { TryRuleResponse } from '../gen/wardeon/v1/rule_pb'
import { sentence, time } from '../lib/format'
import { call, rules } from '../lib/hub'
import { afresh, CHANGE_MS, MAX_TEXT_BYTES, outcome, PASTS, tests, textProblem } from '../lib/rules'
import { EventTable } from './EventTable'

interface Props {
  /** The id of the rule it takes the place of; empty for a new one. */
  id: string
  /** What there is now, or what a new one begins as. */
  text: string
  /** When that was last changed here. */
  changed: bigint
}

export function RuleForm({ id, text, changed }: Props) {
  const navigate = useNavigate()
  const client = useQueryClient()
  const back = () => (id === '' ? navigate({ to: '/rules' }) : navigate({ to: '/rules/$id', params: { id } }))
  const attempt = useMutation({
    mutationFn: (v: { text: string; hours: number }) => call(() => rules.tryRule({ ...v, id }, { timeoutMs: CHANGE_MS }), [Status.InvalidArgument]),
  })
  const save = useMutation({
    mutationFn: (now: string) => call(() => rules.setRule({ text: now, id, changedUnixNanos: changed }, { timeoutMs: CHANGE_MS }), [Status.InvalidArgument]),
    onSuccess: async ({ rule }) => {
      const isOff = rule?.state === RuleState.OFF
      notifications.show({ title: id === '' ? 'The rule is added' : 'The rule is changed', message: isOff ? 'It is off, so nothing is held against it.' : 'Every event from now on is held against it.' })
      await afresh(client)
      await navigate({ to: '/rules/$id', params: { id: rule?.id ?? id }, ignoreBlocker: true })
    },
  })
  const form = useForm({ defaultValues: { text, hours: '24' }, onSubmit: ({ value }) => save.mutate(value.text) })
  const now = useStore(form.store, (s) => s.values)
  const problem = textProblem(now.text)
  // The result of a trial is of the text it was made with.
  const tried = attempt.variables?.text === now.text ? attempt : undefined
  const leave = useBlocker({ shouldBlockFn: () => form.state.values.text !== text, enableBeforeUnload: () => form.state.values.text !== text, withResolver: true })

  return (
    <form
      onSubmit={(e) => {
        e.preventDefault()
        void form.handleSubmit()
      }}
    >
      <Stack gap="md">
        <form.Field name="text" validators={{ onSubmit: ({ value }) => textProblem(value) }}>
          {(field) => (
            <Textarea
              label="Rule"
              description={<>In the Sigma format, the one thousands of published rules are written in. <Anchor href="https://sigmahq.io/docs/basics/rules.html" target="_blank" rel="noreferrer" size="xs">How a rule is written</Anchor></>}
              autosize
              minRows={16}
              maxRows={32}
              spellCheck={false}
              autoComplete="off"
              styles={{ input: { fontFamily: 'var(--mantine-font-family-monospace)' } }}
              maxLength={MAX_TEXT_BYTES}
              value={field.state.value}
              onChange={(e) => field.handleChange(e.currentTarget.value)}
              error={field.state.meta.errors[0]}
            />
          )}
        </form.Field>
        <Group align="flex-end">
          <form.Field name="hours">
            {(field) => <Select label="Stored events to try it on" data={PASTS} allowDeselect={false} value={field.state.value} onChange={(v) => v !== null && field.handleChange(v)} />}
          </form.Field>
          <Button variant="default" disabled={problem !== undefined} loading={attempt.isPending} onClick={() => attempt.mutate({ text: now.text, hours: Number(now.hours) })}>Try it</Button>
          <Text size="sm" c="dimmed">This changes nothing and raises no alert.</Text>
        </Group>
        {tried?.isError && <Alert color="red" title="It could not be tried" role="alert">{tried.error.message}</Alert>}
        {tried?.data && <Result r={tried.data} isPast={tried.variables?.hours !== 0} />}
        {save.isError && save.variables === now.text && <Alert color="red" title="The rule is not saved" role="alert">{save.error.message}</Alert>}
        <Group justify="flex-end">
          <Button variant="default" onClick={() => void back()}>Cancel</Button>
          <Button type="submit" loading={save.isPending}>{id === '' ? 'Add the rule' : 'Save'}</Button>
        </Group>
      </Stack>
      <Modal opened={leave.status === 'blocked'} onClose={() => leave.reset?.()} title="Leave without saving">
        <Stack gap="md">
          <Text>What you changed on this rule is not saved.</Text>
          <Group justify="flex-end">
            <Button variant="default" onClick={() => leave.reset?.()}>Stay here</Button>
            <Button color="red" onClick={() => leave.proceed?.()}>Leave</Button>
          </Group>
        </Stack>
      </Modal>
    </form>
  )
}

/** What came of a trial. */
function Result({ r, isPast }: { r: TryRuleResponse; isPast: boolean }) {
  if (r.problem !== '' || r.rule === undefined) return <Alert color="red" title="It cannot run as it is" role="alert" style={{ whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>{sentence(r.problem)}</Alert>
  const own = tests(r.rule)

  return (
    <Stack gap="xs" role="status">
      <Title order={2} size="h4">What it finds</Title>
      <Text>{own === 'none' ? 'It can run. It has no tests of its own, so nothing tells when a later change breaks it.' : `It can run, and passes its own tests: ${own}.`}{isPast && ` ${outcome(r)}`}</Text>
      {isPast && r.looked > 0n && <Text size="sm" c="dimmed">Events from {time(r.fromUnixNanos)} to {time(r.untilUnixNanos)}.{r.outOfTime && ' There are more than it had time for, so it may match more often.'}</Text>}
      {r.silences.length > 0 && <Alert color="yellow" title="Other rules raise no alert of their own any more" style={{ wordBreak: 'break-word' }}>This one counts what they match: {r.silences.join(', ')}. To keep their alerts, write <b>generate: true</b> in its correlation.</Alert>}
      {r.events.length > 0 && <EventTable events={r.events} />}
    </Stack>
  )
}
