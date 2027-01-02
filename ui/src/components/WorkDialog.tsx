// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// Handing alerts to somebody, closing them, and writing a note on one.

import { Alert, Button, Group, Loader, Modal, Radio, Select, Stack, Text, Textarea } from '@mantine/core'
import { notifications } from '@mantine/notifications'
import { Code as Status } from '@connectrpc/connect'
import type { MessageInitShape } from '@bufbuild/protobuf'
import { useForm } from '@tanstack/react-form'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { AlertStatus, Verdict, type Alert as Found, type WorkOnAlertsRequestSchema } from '../gen/wardeon/v1/detection_pb'
import { count } from '../lib/format'
import { call, detection } from '../lib/hub'
import { MAX_NOTE_BYTES, noteProblem } from '../lib/work'

/** What is to be done, and about which alerts. */
export interface Task {
  do: 'hand' | 'close' | 'note'
  alerts: readonly Pick<Found, 'id' | 'title' | 'work'>[]
}

/** The titles shown of more than one alert. */
const SHOWN = 3

function title({ do: what, alerts }: Task): string {
  if (what === 'note') return 'Add a note'
  return `${what === 'hand' ? 'Hand over' : 'Close'} ${alerts.length === 1 ? 'an alert' : count(alerts.length, 'alert')}`
}

const VERDICTS = [
  { value: Verdict.HANDLED, label: 'Handled', description: 'It was an attack or a fault, and it is dealt with.' },
  { value: Verdict.EXPECTED, label: 'Expected', description: 'It happened and was meant to, such as a test or planned work.' },
  { value: Verdict.FALSE_ALARM, label: 'False alarm', description: 'What the rule says did not happen.' },
]

/** The choice of nobody. An account cannot have this name. */
const NOBODY = ' '

type Ask = MessageInitShape<typeof WorkOnAlertsRequestSchema>

/** Tells of something done to this many alerts. */
function told(one: string, several: string, message: string, n: number) {
  notifications.show({ title: n === 1 ? one : several, message })
}

/** How many alerts are in progress now. */
function inProgress(n: number): string {
  return `${count(n, 'alert')} ${n === 1 ? 'is' : 'are'} in progress.`
}

/** Does something about alerts, and has all that shows them asked for again. */
export function useWork(onSuccess?: (ask: Ask) => void) {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (ask: Ask) => call(() => detection.workOnAlerts(ask, { timeoutMs: 10_000 }), [Status.InvalidArgument, Status.NotFound]),
    onSuccess: (_, ask) => {
      onSuccess?.(ask)
      return Promise.all([client.invalidateQueries({ queryKey: ['detection'] }), client.invalidateQueries({ queryKey: ['hub', 'status'] })])
    },
  })
}

/** Takes up alerts as the account `me`. */
export function useTake(me: string, onSuccess?: () => void) {
  const work = useWork(({ ids }) => {
    const n = ids?.length ?? 0
    told('You look after it now', 'You look after them now', inProgress(n), n)
    onSuccess?.()
  })
  return { ...work, take: (ids: bigint[]) => work.mutate({ ids, status: AlertStatus.IN_PROGRESS, owner: me }) }
}

/** What the alerts are called, which comes from the rules. */
export function Which({ alerts }: { alerts: Task['alerts'] }) {
  const more = alerts.length - SHOWN
  return (
    <div>
      {alerts.slice(0, SHOWN).map((a) => <Text key={String(a.id)} fw={600} style={{ wordBreak: 'break-word' }}>{a.title}</Text>)}
      {more > 0 && <Text size="sm" c="dimmed">and {more.toLocaleString()} more</Text>}
    </div>
  )
}

export function WorkDialog({ task, close, done }: { task: Task | null; close: () => void; done?: () => void }) {
  const end = () => {
    done?.()
    close()
  }
  return (
    <Modal opened={task !== null} onClose={close} title={task && title(task)}>
      {task?.do === 'hand' && <Hand alerts={task.alerts} close={close} done={end} />}
      {task?.do === 'close' && <Close alerts={task.alerts} close={close} done={end} />}
      {task?.do === 'note' && <Note alerts={task.alerts} close={close} done={end} />}
    </Modal>
  )
}

interface FormProps {
  alerts: Task['alerts']
  close: () => void
  done: () => void
}

interface NoteFieldProps {
  value: string
  onChange: (v: string) => void
  error: string | undefined
  isNeeded?: boolean
}

function NoteField({ value, onChange, error, isNeeded = false }: NoteFieldProps) {
  return (
    <Textarea
      label="Note"
      description={isNeeded ? undefined : 'May stay empty. Everybody who can sign in can read it.'}
      autosize
      minRows={3}
      maxRows={12}
      maxLength={MAX_NOTE_BYTES}
      data-autofocus={isNeeded || undefined}
      value={value}
      onChange={(e) => onChange(e.currentTarget.value)}
      error={error}
    />
  )
}

function Hand({ alerts, close, done }: FormProps) {
  const ids = alerts.map((a) => a.id)
  const owners = useQuery({
    queryKey: ['access', 'owners'],
    queryFn: ({ signal }) => call(() => detection.listOwners({}, { signal, timeoutMs: 10_000 })),
  })
  const isOne = alerts.length === 1
  const work = useWork(({ owner }) => {
    if (owner) told(`${owner} looks after it now`, `${owner} looks after them now`, inProgress(ids.length), ids.length)
    else told('Nobody looks after it now', 'Nobody looks after them now', `${count(ids.length, 'alert')} ${isOne ? 'is' : 'are'} new again.`, ids.length)
    done()
  })
  const has = isOne ? (alerts[0]?.work?.owner ?? '') : ''
  const nobody = { value: NOBODY, label: `Nobody, put ${isOne ? 'it' : 'them'} back among the new ones` }
  const choices = owners.data ? [...owners.data.names.filter((n) => n !== has), nobody] : []
  const form = useForm({
    defaultValues: { owner: '', note: '' },
    onSubmit: ({ value: { owner, note } }) => work.mutate(owner === NOBODY ? { ids, status: AlertStatus.NEW, note } : { ids, status: AlertStatus.IN_PROGRESS, owner, note }),
  })

  return (
    <form
      onSubmit={(e) => {
        e.preventDefault()
        void form.handleSubmit()
      }}
    >
      <Stack gap="md">
        <Which alerts={alerts} />
        {owners.isError ? (
          <>
            <Alert color="red" title="Accounts could not be loaded" role="alert">{owners.error.message}</Alert>
            <Button variant="default" loading={owners.isFetching} onClick={() => void owners.refetch()}>Try again</Button>
          </>
        ) : (
          <form.Field name="owner" validators={{ onSubmit: ({ value }) => (value === '' ? `Choose who looks after ${isOne ? 'it' : 'them'}.` : undefined) }}>
            {(field) => (
              <Select
                label={`Who looks after ${isOne ? 'it' : 'them'}`}
                description={has === '' ? undefined : `${has} does now.`}
                placeholder="Choose an account"
                nothingFoundMessage={owners.isPending ? 'Loading accounts…' : 'No such account'}
                rightSection={owners.isPending && <Loader size="xs" aria-label="Loading accounts" />}
                data={choices}
                allowDeselect={false}
                searchable={(owners.data?.names.length ?? 0) > 10}
                data-autofocus
                value={field.state.value === '' ? null : field.state.value}
                onChange={(v) => field.handleChange(v ?? '')}
                error={field.state.meta.errors[0]}
              />
            )}
          </form.Field>
        )}
        <form.Field name="note" validators={{ onSubmit: ({ value }) => noteProblem(value) }}>
          {(field) => <NoteField value={field.state.value} onChange={field.handleChange} error={field.state.meta.errors[0]} />}
        </form.Field>
        {work.isError && <Alert color="red" title="Nothing is handed over" role="alert">{work.error.message}</Alert>}
        <Group justify="flex-end">
          <Button variant="default" onClick={close}>Cancel</Button>
          <Button type="submit" disabled={!owners.isSuccess} loading={work.isPending}>Hand over</Button>
        </Group>
      </Stack>
    </form>
  )
}

function Close({ alerts, close, done }: FormProps) {
  const ids = alerts.map((a) => a.id)
  const it = alerts.length === 1 ? 'it' : 'they'
  const work = useWork(() => {
    told('The alert is closed', `${count(ids.length, 'alert')} are closed`, 'If the same happens again, it raises another alert.', ids.length)
    done()
  })
  const form = useForm({
    defaultValues: { verdict: '', note: '' },
    onSubmit: ({ value: { verdict, note } }) => work.mutate({ ids, status: AlertStatus.CLOSED, verdict: Number(verdict) as Verdict, note }),
  })

  return (
    <form
      onSubmit={(e) => {
        e.preventDefault()
        void form.handleSubmit()
      }}
    >
      <Stack gap="md">
        <Which alerts={alerts} />
        <form.Field name="verdict" validators={{ onSubmit: ({ value }) => (value === '' ? `Choose what ${it} turned out to be.` : undefined) }}>
          {(field) => (
            <Radio.Group label={`What ${it} turned out to be`} value={field.state.value} onChange={field.handleChange} error={field.state.meta.errors[0]}>
              <Stack gap="xs" mt="xs" mb={field.state.meta.errors.length > 0 ? 'xs' : 0}>
                {VERDICTS.map((v, i) => <Radio key={v.value} data-autofocus={i === 0 || undefined} value={String(v.value)} label={v.label} description={v.description} />)}
              </Stack>
            </Radio.Group>
          )}
        </form.Field>
        <form.Field name="note" validators={{ onSubmit: ({ value }) => noteProblem(value) }}>
          {(field) => <NoteField value={field.state.value} onChange={field.handleChange} error={field.state.meta.errors[0]} />}
        </form.Field>
        {work.isError && <Alert color="red" title="Nothing is closed" role="alert">{work.error.message}</Alert>}
        <Group justify="flex-end">
          <Button variant="default" onClick={close}>Cancel</Button>
          <Button type="submit" loading={work.isPending}>Close {count(alerts.length, 'alert')}</Button>
        </Group>
      </Stack>
    </form>
  )
}

function Note({ alerts, close, done }: FormProps) {
  const ids = alerts.map((a) => a.id)
  const work = useWork(() => {
    told('The note is added', 'The note is added', 'Everybody who can sign in can read it.', ids.length)
    done()
  })
  const form = useForm({
    defaultValues: { note: '' },
    onSubmit: ({ value: { note } }) => work.mutate({ ids, note }),
  })

  return (
    <form
      onSubmit={(e) => {
        e.preventDefault()
        void form.handleSubmit()
      }}
    >
      <Stack gap="md">
        <Which alerts={alerts} />
        <form.Field name="note" validators={{ onSubmit: ({ value }) => (value.trim() === '' ? 'Write something first.' : noteProblem(value)) }}>
          {(field) => <NoteField isNeeded value={field.state.value} onChange={field.handleChange} error={field.state.meta.errors[0]} />}
        </form.Field>
        {work.isError && <Alert color="red" title="The note is not added" role="alert">{work.error.message}</Alert>}
        <Group justify="flex-end">
          <Button variant="default" onClick={close}>Cancel</Button>
          <Button type="submit" loading={work.isPending}>Add the note</Button>
        </Group>
      </Stack>
    </form>
  )
}
