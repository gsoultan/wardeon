// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// Adding what hosts do by themselves at an alert, trying it on the alerts
// there were, changing it, and removing it.

import { Alert, Button, Checkbox, Group, Modal, MultiSelect, Radio, Select, SimpleGrid, Stack, Text, TextInput } from '@mantine/core'
import { notifications } from '@mantine/notifications'
import { Code as Status } from '@connectrpc/connect'
import { useForm, useStore } from '@tanstack/react-form'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import type { Playbook, TryPlaybookResponse } from '../gen/wardeon/v1/playbook_pb'
import { ago, count, sentence, time } from '../lib/format'
import { call, playbooks } from '../lib/hub'
import { does, DOES, followed, lengths, MAX_NAME, outcome, playbookOf, problems, trialOf, valuesOf, type Values } from '../lib/playbooks'
import { hostsFor, KIND_NAMES, KINDS, MAX_TARGET, respondersQuery, type Kind } from '../lib/responses'
import { TextLink } from './TextLink'

/** What the Playbooks page is asked to do, and to which playbook. */
export type Task = { do: 'add' } | { do: 'change' | 'remove'; playbook: Playbook }

const TITLE = { add: 'Add a playbook', change: 'Change a playbook', remove: 'Remove a playbook' }

/** What the hub knows of playbooks is under this key. */
export const PLAYBOOKS = ['playbooks'] as const

/** More rules than this are not drawn at once: typing finds the rest. */
const MAX_SHOWN = 100

export function PlaybookDialog({ task, close }: { task: Task | null; close: () => void }) {
  return (
    <Modal opened={task !== null} onClose={close} title={task && TITLE[task.do]} size="lg">
      {task?.do === 'add' && <Edit before={undefined} close={close} />}
      {task?.do === 'change' && <Edit before={task.playbook} close={close} />}
      {task?.do === 'remove' && <Remove playbook={task.playbook} close={close} />}
    </Modal>
  )
}

/** Runs a change and has the list of playbooks asked for again. */
export function useChange<T, R>(run: (input: T) => Promise<R>, onSuccess?: (result: R, input: T) => void) {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (input: T) => call(() => run(input), [Status.InvalidArgument]),
    onSuccess: (result, input) => {
      onSuccess?.(result, input)
      return client.invalidateQueries({ queryKey: PLAYBOOKS })
    },
  })
}

function Edit({ before, close }: { before: Playbook | undefined; close: () => void }) {
  const save = useChange(
    (p: Playbook) => playbooks.setPlaybook({ playbook: p }, { timeoutMs: 10_000 }),
    (_, p) => {
      notifications.show({ title: before ? 'The playbook is changed' : 'The playbook is added', message: p.enabled ? 'It follows the alerts that come from now on.' : 'It is off, so it does nothing.' })
      close()
    },
  )
  const trial = useMutation({
    mutationFn: (v: Values) => call(() => playbooks.tryPlaybook({ playbook: playbookOf(v, before?.id ?? 0n, true) }, { timeoutMs: 30_000 }), [Status.InvalidArgument]),
  })
  const form = useForm({ defaultValues: valuesOf(before), onSubmit: ({ value }) => save.mutate(playbookOf(value, before?.id ?? 0n, before?.enabled ?? true)) })
  const values = useStore(form.store, (s) => s.values)
  const { kind } = values
  const triggers = useQuery({
    queryKey: [...PLAYBOOKS, 'triggers', kind],
    queryFn: ({ signal }) => call(() => playbooks.listTriggers({ kind: KINDS[kind].kind }, { signal, timeoutMs: 10_000 })),
  })
  const hosts = useQuery(respondersQuery)
  const check = (name: keyof Values) => ({ onSubmit: () => problems(form.state.values)[name] })
  // Rules that cannot be followed for what is chosen now are left out.
  const rules = followed(values.rules, triggers.data?.triggers ?? [])
  const gone = triggers.isSuccess ? values.rules.length - rules.length : 0
  const send = async (then: () => unknown) => {
    if (gone > 0) form.setFieldValue('rules', rules)
    await form.validateAllFields('submit')
    if (Object.keys(problems(form.state.values)).length === 0) void then()
  }

  return (
    <form
      onSubmit={(e) => {
        e.preventDefault()
        void send(form.handleSubmit)
      }}
    >
      <Stack gap="md">
        <form.Field name="name" validators={check('name')}>
          {(field) => <TextInput label="Name" placeholder="Block who guesses passwords" autoComplete="off" data-autofocus maxLength={MAX_NAME} value={field.state.value} onChange={(e) => field.handleChange(e.currentTarget.value)} error={field.state.meta.errors[0]} />}
        </form.Field>
        <form.Field name="kind">
          {(field) => (
            <Radio.Group label="What is to be done" value={field.state.value} onChange={(v) => field.handleChange(v as Kind)}>
              <Stack gap="xs" mt="xs">
                {KIND_NAMES.map((k) => <Radio key={k} value={k} label={DOES[k].label} description={DOES[k].description} />)}
              </Stack>
            </Radio.Group>
          )}
        </form.Field>
        {hosts.isSuccess && hostsFor(KINDS[kind].kind, hosts.data.responders).length === 0 && <Alert color="yellow" title="No host lets the hub do this">The page Responses says how to allow it. Until a host does, the playbook does nothing.</Alert>}
        {hosts.isError && <Alert color="red" title="The hosts could not be loaded">{hosts.error.message}</Alert>}
        <form.Field name="rules" validators={check('rules')}>
          {(field) => (
            <MultiSelect
              label="At an alert of"
              description={kind === 'isolate' ? 'Any of these rules.' : kind === 'block' ? 'Any of these rules. Those whose alerts are about one address can be chosen.' : 'Any of these rules. Those whose alerts are about one account can be chosen.'}
              data={triggers.data?.triggers.map((t) => ({ value: t.ruleId, label: t.title })) ?? []}
              {...(rules.length === 0 && { placeholder: triggers.isPending ? 'Loading rules…' : 'Choose rules' })}
              disabled={!triggers.isSuccess}
              searchable
              limit={MAX_SHOWN}
              nothingFoundMessage="No such rule can be followed"
              value={rules}
              onChange={field.handleChange}
              error={field.state.meta.errors[0]}
            />
          )}
        </form.Field>
        {triggers.isError && <Alert color="red" title="The rules could not be loaded">{triggers.error.message}</Alert>}
        {gone > 0 && <Alert color="yellow" title={`${count(gone, 'rule')} left out`}>The hub has no such rule any more, or its alerts are not about what is chosen above.</Alert>}
        {kind !== 'isolate' && (
          <form.Field name="isEverywhere">
            {(field) => (
              <Radio.Group label="Where" value={field.state.value ? 'every' : 'one'} onChange={(v) => field.handleChange(v === 'every')}>
                <Stack gap="xs" mt="xs">
                  <Radio value="one" label="On the host of the alert" />
                  <Radio value="every" label="On every host" description="Every one that lets the hub do it." />
                </Stack>
              </Radio.Group>
            )}
          </form.Field>
        )}
        <SimpleGrid cols={{ base: 1, sm: 2 }}>
          <form.Field name="minutes">
            {(field) => <Select label="How long" description="Then it is undone by itself." data={lengths(String(before?.minutes ?? field.state.value))} allowDeselect={false} value={field.state.value} onChange={(v) => v !== null && field.handleChange(v)} />}
          </form.Field>
          <form.Field name="most" validators={check('most')}>
            {(field) => <TextInput label="Alerts an hour, at most" description="Those beyond it are left alone." inputMode="numeric" autoComplete="off" maxLength={4} value={field.state.value} onChange={(e) => field.handleChange(e.currentTarget.value.trim())} error={field.state.meta.errors[0]} />}
          </form.Field>
        </SimpleGrid>
        <form.Field name="keep" validators={check('keep')}>
          {(field) => <TextInput label="Leave alone" description={KEEP[kind].description} placeholder={KEEP[kind].placeholder} autoComplete="off" spellCheck={false} maxLength={MAX_TARGET * 50} value={field.state.value} onChange={(e) => field.handleChange(e.currentTarget.value)} error={field.state.meta.errors[0]} />}
        </form.Field>
        <form.Field name="asks">
          {(field) => <Checkbox label="Ask an administrator each time" description="It waits on the page Responses, for up to a day, until one agrees." checked={field.state.value} onChange={(e) => field.handleChange(e.currentTarget.checked)} />}
        </form.Field>
        {!values.asks && <Alert color="yellow" title="It acts without asking anybody">{RISK[kind]}</Alert>}
        {(trial.isSuccess || trial.isError) && trial.variables !== values && <Text size="sm" c="dimmed" role="status">It was changed since it was tried.</Text>}
        {trial.isSuccess && trial.variables === values && <Tried trial={trial.data} values={values} />}
        {trial.isError && trial.variables === values && <Alert color="red" title="It could not be tried" role="alert">{trial.error.message}</Alert>}
        {save.isError && <Alert color="red" title="The playbook is not saved" role="alert">{save.error.message}</Alert>}
        <Group justify="flex-end">
          <Button variant="default" onClick={close}>Cancel</Button>
          <Button variant="default" disabled={!triggers.isSuccess} loading={trial.isPending} onClick={() => void send(() => trial.mutate(form.state.values))}>Try it on the last 7 days</Button>
          <Button type="submit" disabled={!triggers.isSuccess} loading={save.isPending}>{before ? 'Save' : 'Add the playbook'}</Button>
        </Group>
      </Stack>
    </form>
  )
}

const KEEP: Record<Kind, { description: string; placeholder: string }> = {
  block: { description: 'Addresses and networks, such as those of your office. Put a comma between them.', placeholder: '198.51.100.0/24, 10.0.0.0/8' },
  lock: { description: 'Accounts that must stay open. Put a comma between them.', placeholder: 'backup, deploy' },
  isolate: { description: 'Hosts that must stay up. Put a comma between them.', placeholder: 'db-01, mail-01' },
}

/** What goes wrong if whoever attacks knows of it. */
const RISK: Record<Kind, string> = {
  block: 'Whoever can have an alert name an address can have it blocked. Leave alone those that you cannot do without.',
  lock: 'Whoever guesses at an account can have it locked. Leave alone those that you cannot do without.',
  isolate: 'What the host serves is down until it ends or somebody undoes it. Leave alone those that you cannot do without.',
}

/** What the playbook would have done. */
function Tried({ trial, values }: { trial: TryPlaybookResponse; values: Values }) {
  return (
    <Alert color="gray" title="Nothing was done" role="status">
      <Stack gap="xs">
        <Text size="sm">{outcome(trial, values.asks)}</Text>
        {trial.trials.map((t) => (
          <div key={`${t.alertId} ${t.host}`}>
            <Text size="sm" fw={500} style={{ wordBreak: 'break-word' }}>{trialOf(t, values.kind)}</Text>
            {t.problem !== '' && <Text size="sm" c="red" style={{ wordBreak: 'break-word' }}>Not done: {sentence(t.problem)}</Text>}
            <Text size="sm" c="dimmed"><span title={time(t.timeUnixNanos)}>{ago(t.timeUnixNanos)}</span>, <TextLink to="/alerts/$id" params={{ id: String(t.alertId) }} target="_blank" size="sm">the alert</TextLink></Text>
          </div>
        ))}
      </Stack>
    </Alert>
  )
}

function Remove({ playbook: p, close }: { playbook: Playbook; close: () => void }) {
  const remove = useChange(
    () => playbooks.removePlaybook({ id: p.id }, { timeoutMs: 10_000 }),
    () => {
      notifications.show({ title: 'The playbook is removed', message: 'What it asked for is on the page Responses, where it can be undone.' })
      close()
    },
  )

  return (
    <Stack gap="md">
      <div>
        <Text fw={600} style={{ wordBreak: 'break-word' }}>{p.name}</Text>
        <Text size="sm" c="dimmed">{does(p)}</Text>
      </div>
      <Text>It follows no alert any more. What is in force stays until it ends or somebody undoes it.</Text>
      {remove.isError && <Alert color="red" title="The playbook is not removed" role="alert">{remove.error.message}</Alert>}
      <Group justify="flex-end">
        <Button variant="default" onClick={close}>Cancel</Button>
        <Button color="red" loading={remove.isPending} onClick={() => remove.mutate(undefined)}>Remove {p.name}</Button>
      </Group>
    </Stack>
  )
}
