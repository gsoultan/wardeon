// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// Having hosts do something: asking for it, deciding about what somebody
// else asked for, and undoing it.

import { Alert, Button, Group, Modal, MultiSelect, Radio, Select, SimpleGrid, Stack, Text, Textarea, TextInput } from '@mantine/core'
import { notifications } from '@mantine/notifications'
import { Code as Status } from '@connectrpc/connect'
import { useForm, useStore } from '@tanstack/react-form'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { ActionKind, ActionState, type Action, type StartActionRequest } from '../gen/wardeon/v1/response_pb'
import type { Process } from '../gen/wardeon/v1/inventory_pb'
import { count } from '../lib/format'
import { call, responses } from '../lib/hub'
import { asker, awayOf, hostsFor, isAlone, KIND_NAMES, KINDS, length, LENGTHS, MAX_REASON, MAX_TARGET, order, problems, requestOf, respondersQuery, RESPONSES, stopOf, valuesOf, type Kind, type Values } from '../lib/responses'
import { sessionQuery } from '../queryClient'

/** What is asked for: something new, with what is known of it, or a change to something. */
export type Task =
  | { do: 'start'; known: Partial<Values>; alertId?: bigint }
  | { do: 'stop'; host: string; process: Process }
  | { do: 'decide' | 'end'; action: Action }

const TITLE = { start: 'Act on a host', stop: 'Stop a process', decide: 'Decide about an action', end: 'Undo an action' }

function titleOf(t: Task): string {
  return t.do === 'end' && t.action.state !== ActionState.IN_FORCE ? 'Take an action back' : TITLE[t.do]
}

export function ActionDialog({ task, close }: { task: Task | null; close: () => void }) {
  return (
    <Modal opened={task !== null} onClose={close} title={task && titleOf(task)} size="lg">
      {task?.do === 'start' && <Start known={task.known} alertId={task.alertId ?? 0n} close={close} />}
      {task?.do === 'stop' && <Stop host={task.host} process={task.process} close={close} />}
      {task?.do === 'decide' && <Decide action={task.action} close={close} />}
      {task?.do === 'end' && <End action={task.action} close={close} />}
    </Modal>
  )
}

/** Runs a change and has everything about actions asked for again. */
function useChange<T, R>(run: (input: T) => Promise<R>, onSuccess: (result: R, input: T) => void) {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (input: T) => call(() => run(input), [Status.InvalidArgument]),
    onSuccess: (result, input) => {
      onSuccess(result, input)
      return client.invalidateQueries({ queryKey: RESPONSES })
    },
  })
}

/** Asks for something, and says whether it is on its way or waits. */
function useStart(close: () => void) {
  return useChange(
    (req: StartActionRequest) => responses.startAction(req, { timeoutMs: 10_000 }),
    ({ actions }) => {
      const on = actions.length === 1 ? (actions[0]?.host ?? '') : count(actions.length, 'host')
      if (actions.some((a) => a.state === ActionState.WAITING)) notifications.show({ title: 'An administrator has to agree', message: `Nothing is done on ${on} until then. It is on the page Responses.` })
      else notifications.show({ title: 'It is on its way', message: `What comes of it on ${on} is on the page Responses.` })
      close()
    },
  )
}

/** Whether whoever is signed in has this done without asking anybody. */
function useAlone(kind: ActionKind): boolean {
  return isAlone(kind, useQuery(sessionQuery).data?.session?.role)
}

function Asks() {
  return <Alert color="yellow" title="An administrator has to agree">This may stop work on the host, so it waits, for up to a day, until one does.</Alert>
}

/** Those who will not do it at once. */
function Away({ hosts }: { hosts: readonly string[] }) {
  if (hosts.length === 0) return null
  const which = hosts.length === 1 ? `The agent of ${hosts[0]} is` : `The agents of ${hosts.length} hosts are`
  return <Alert color="yellow" title={`${which} away`}>The hub keeps asking for 15 minutes. Where the agent is not back by then, nothing is done.</Alert>
}

function Start({ known, alertId, close }: { known: Partial<Values>; alertId: bigint; close: () => void }) {
  const hosts = useQuery(respondersQuery)
  const all = hosts.data?.responders ?? []
  const save = useStart(close)
  const form = useForm({ defaultValues: valuesOf(known), onSubmit: ({ value }) => save.mutate(requestOf(value, alertId)) })
  const kind = useStore(form.store, (s) => s.values.kind)
  const alone = useAlone(KINDS[kind].kind)
  const able = hostsFor(KINDS[kind].kind, all)
  const away = awayOf(useStore(form.store, (s) => s.values.hosts), all)
  const check = (name: string) => ({ onSubmit: () => problems(form.state.values)[name] })
  // A host that does not allow what is chosen now stays out of it.
  const choose = (to: Kind) => {
    const can = hostsFor(KINDS[to].kind, all)
    form.setFieldValue('hosts', (now) => now.filter((h) => can.includes(h)))
    form.setFieldValue('kind', to)
  }

  return (
    <form
      onSubmit={(e) => {
        e.preventDefault()
        void form.handleSubmit()
      }}
    >
      <Stack gap="md">
        <Radio.Group label="What is to be done" value={kind} onChange={(v) => choose(v as Kind)}>
          <Stack gap="xs" mt="xs">
            {KIND_NAMES.map((k) => <Radio key={k} value={k} label={KINDS[k].label} description={KINDS[k].description} disabled={hostsFor(KINDS[k].kind, all).length === 0} {...(k === kind && { 'data-autofocus': true })} />)}
          </Stack>
        </Radio.Group>
        {kind === 'block' && (
          <form.Field name="address" validators={check('address')}>
            {(field) => <TextInput label="Address" placeholder="203.0.113.9" autoComplete="off" spellCheck={false} maxLength={MAX_TARGET} value={field.state.value} onChange={(e) => field.handleChange(e.currentTarget.value)} error={field.state.meta.errors[0]} />}
          </form.Field>
        )}
        {kind === 'lock' && (
          <form.Field name="account" validators={check('account')}>
            {(field) => <TextInput label="Account" placeholder="deploy" autoComplete="off" spellCheck={false} maxLength={MAX_TARGET} value={field.state.value} onChange={(e) => field.handleChange(e.currentTarget.value)} error={field.state.meta.errors[0]} />}
          </form.Field>
        )}
        <form.Field name="hosts" validators={check('hosts')}>
          {(field) => <MultiSelect label="Where" description="The hosts that allow it." data={able} {...(field.state.value.length === 0 && { placeholder: 'Choose hosts' })} searchable={able.length > 10} nothingFoundMessage="No such host allows it" value={field.state.value} onChange={field.handleChange} error={field.state.meta.errors[0]} />}
        </form.Field>
        <SimpleGrid cols={{ base: 1, sm: 2 }}>
          <form.Field name="minutes">
            {(field) => <Select label="How long" description="Then it is undone by itself." data={LENGTHS} allowDeselect={false} value={field.state.value} onChange={(v) => v !== null && field.handleChange(v)} />}
          </form.Field>
        </SimpleGrid>
        <form.Field name="reason" validators={check('reason')}>
          {(field) => <Why value={field.state.value} change={field.handleChange} error={field.state.meta.errors[0]} />}
        </form.Field>
        {hosts.isError && <Alert color="red" title="The hosts could not be loaded">{hosts.error.message}</Alert>}
        <Away hosts={away} />
        {!alone && <Asks />}
        {save.isError && <Alert color="red" title="Nothing is done" role="alert">{save.error.message}</Alert>}
        <Group justify="flex-end">
          <Button variant="default" onClick={close}>Cancel</Button>
          <Button type="submit" color="red" loading={save.isPending}>{alone ? KINDS[kind].label : 'Ask for it'}</Button>
        </Group>
      </Stack>
    </form>
  )
}

function Why({ value, change, error, focus = false }: { value: string; change: (v: string) => void; error: string | undefined; focus?: boolean }) {
  return (
    <Textarea
      label="Why"
      description="Everybody who can sign in can read it."
      placeholder="It tries one password after another"
      autosize
      minRows={2}
      maxRows={6}
      maxLength={MAX_REASON}
      value={value}
      onChange={(e) => change(e.currentTarget.value)}
      error={error}
      {...(focus && { 'data-autofocus': true })}
    />
  )
}

function Stop({ host, process: p, close }: { host: string; process: Process; close: () => void }) {
  const alone = useAlone(ActionKind.STOP_PROCESS)
  const away = awayOf([host], useQuery(respondersQuery).data?.responders ?? [])
  const save = useStart(close)
  const form = useForm({
    defaultValues: { reason: '' },
    onSubmit: ({ value }) => save.mutate(stopOf(host, p, value.reason)),
  })

  return (
    <form
      onSubmit={(e) => {
        e.preventDefault()
        void form.handleSubmit()
      }}
    >
      <Stack gap="md">
        <div>
          <Text fw={600} style={{ wordBreak: 'break-word' }}>{p.name} ({p.pid}) on {host}</Text>
          {p.command !== '' && <Text size="sm" ff="monospace" style={{ wordBreak: 'break-all' }}>{p.command}</Text>}
        </div>
        <Text>It is ended at once and cannot save anything first. A service may start it again.</Text>
        <form.Field name="reason" validators={{ onSubmit: ({ value }) => (value.trim() === '' ? 'Write why, for whoever reads it later.' : undefined) }}>
          {(field) => <Why focus value={field.state.value} change={field.handleChange} error={field.state.meta.errors[0]} />}
        </form.Field>
        <Away hosts={away} />
        {!alone && <Asks />}
        {save.isError && <Alert color="red" title="The process is not stopped" role="alert">{save.error.message}</Alert>}
        <Group justify="flex-end">
          <Button variant="default" onClick={close}>Cancel</Button>
          <Button type="submit" color="red" loading={save.isPending}>{alone ? 'Stop the process' : 'Ask for it'}</Button>
        </Group>
      </Stack>
    </form>
  )
}

/** What an action is, above what is asked about it. */
function About({ action: a }: { action: Action }) {
  const long = length(a.minutes)
  const how = a.kind === ActionKind.ISOLATE_HOST ? `For ${long}` : `On ${a.host}${long === '' ? '' : `, for ${long}`}`
  return (
    <div>
      <Text fw={600} style={{ wordBreak: 'break-word' }}>{order(a)}</Text>
      <Text size="sm" style={{ wordBreak: 'break-word' }}>{how}</Text>
      <Text size="sm" c="dimmed" style={{ whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>Asked for by {asker(a)}: {a.reason}</Text>
    </div>
  )
}

function Decide({ action: a, close }: { action: Action; close: () => void }) {
  const decide = useChange(
    (agree: boolean) => responses.decideAction({ id: a.id, agree }, { timeoutMs: 10_000 }),
    (_, agree) => {
      notifications.show(agree ? { title: 'It is on its way', message: `What comes of it on ${a.host} is on this page.` } : { title: 'It is not done', message: a.playbook === '' ? `${a.askedBy} can see that you did not agree.` : 'The playbook does not ask for it again within a day.' })
      close()
    },
  )

  return (
    <Stack gap="md">
      <About action={a} />
      <Text>{a.kind === ActionKind.ISOLATE_HOST ? 'What the host serves is down until it ends or somebody undoes it.' : a.kind === ActionKind.STOP_PROCESS ? 'It is ended at once and cannot save anything first.' : 'Nobody can sign in to it until it ends or somebody undoes it.'}</Text>
      {decide.isError && <Alert color="red" title="Nothing is decided" role="alert">{decide.error.message}</Alert>}
      <Group justify="flex-end">
        <Button variant="default" onClick={close}>Cancel</Button>
        <Button variant="default" loading={decide.isPending && !decide.variables} disabled={decide.isPending} onClick={() => decide.mutate(false)}>Do not agree</Button>
        <Button color="red" loading={decide.isPending && decide.variables} disabled={decide.isPending} onClick={() => decide.mutate(true)}>Agree</Button>
      </Group>
    </Stack>
  )
}

function End({ action: a, close }: { action: Action; close: () => void }) {
  const stands = a.state === ActionState.IN_FORCE
  const end = useChange(
    () => responses.endAction({ id: a.id }, { timeoutMs: 10_000 }),
    () => {
      notifications.show(stands ? { title: 'It is being undone', message: `${a.host} is told now.` } : { title: 'It is taken back', message: `If ${a.host} was at it already, it is undone there.` })
      close()
    },
  )

  return (
    <Stack gap="md">
      <About action={a} />
      <Text>{stands ? 'This is over as soon as the host hears of it.' : 'The host is not asked for it any more.'}</Text>
      {end.isError && <Alert color="red" title={stands ? 'Nothing is undone' : 'Nothing is taken back'} role="alert">{end.error.message}</Alert>}
      <Group justify="flex-end">
        <Button variant="default" onClick={close}>Cancel</Button>
        <Button color="red" loading={end.isPending} onClick={() => end.mutate(undefined)}>{stands ? 'Undo it' : 'Take it back'}</Button>
      </Group>
    </Stack>
  )
}
