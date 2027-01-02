// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// Adding a list of what is known to be bad, one that others publish or one
// that is written here, changing it, and removing it.

import { Alert, Anchor, Button, Group, Loader, Modal, SegmentedControl, Select, Stack, Text, Textarea, TextInput } from '@mantine/core'
import { notifications } from '@mantine/notifications'
import { Code as Status } from '@connectrpc/connect'
import { useForm, useStore } from '@tanstack/react-form'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import type { ThreatList, ThreatListStatus } from '../gen/wardeon/v1/threat_pb'
import { call, threats } from '../lib/hub'
import { KNOWN, listOf, MAX_ENTRIES, MAX_NAME, MAX_URL, problems, rhythms, sourceOf, valuesOf, type From, type Values } from '../lib/threats'
import { KEPT } from './ChannelFields'

/** What the Threat lists page is asked to do, and to which list. */
export type Task = { do: 'add' } | { do: 'change' | 'remove'; list: ThreatListStatus }

const TITLE = { add: 'Add a threat list', change: 'Change a threat list', remove: 'Remove a threat list' }

/** A change is written to the disk with the whole list, and the table made anew. */
export const CHANGE_MS = 20_000

/** What the hub knows of threat lists is under this key. */
export const THREATS = ['threats'] as const

export function ThreatListDialog({ task, close }: { task: Task | null; close: () => void }) {
  return (
    <Modal opened={task !== null} onClose={close} title={task && TITLE[task.do]} size="lg">
      {task?.do === 'add' && <Edit before={undefined} entries="" close={close} />}
      {task?.do === 'change' && <Change status={task.list} close={close} />}
      {task?.do === 'remove' && <Remove status={task.list} close={close} />}
    </Modal>
  )
}

/** Whether `name` is none that somebody typed. */
function isOffered(name: string): boolean {
  return name.trim() === '' || KNOWN.some((k) => k.name === name)
}

/** Runs a change and has the lists asked for again. */
export function useChange<T, R>(run: (input: T) => Promise<R>, onSuccess?: (result: R, input: T) => void) {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (input: T) => call(() => run(input), [Status.InvalidArgument]),
    onSuccess: (result, input) => {
      onSuccess?.(result, input)
      return client.invalidateQueries({ queryKey: THREATS })
    },
  })
}

/** The form of a list there is, once what is written on it is here. */
function Change({ status, close }: { status: ThreatListStatus; close: () => void }) {
  const list = status.list
  const isWeb = list?.isWeb ?? true
  const id = list?.id ?? 0n
  const entries = useQuery({
    queryKey: [...THREATS, 'entries', String(id)],
    queryFn: ({ signal }) => call(() => threats.readThreatEntries({ id }, { signal, timeoutMs: 10_000 }), [Status.InvalidArgument]),
    enabled: !isWeb,
    // What is typed over must be what there is, and it is not kept here.
    staleTime: 0,
    gcTime: 0,
    refetchOnWindowFocus: false,
    refetchOnReconnect: false,
  })
  if (isWeb) return <Edit before={list} entries="" origin={status.origin} close={close} />
  if (entries.isPending) return <Group gap="xs"><Loader size="xs" /><Text>Loading what is on it…</Text></Group>
  if (entries.isError) return <Alert color="red" title="What is on it could not be loaded">{entries.error.message}</Alert>
  return <Edit before={list} entries={entries.data.entries} close={close} />
}

interface EditProps {
  before: ThreatList | undefined
  entries: string
  origin?: string
  close: () => void
}

function Edit({ before, entries, origin, close }: EditProps) {
  const save = useChange(
    (l: ThreatList) => threats.setThreatList({ list: l }, { timeoutMs: CHANGE_MS }),
    (_, l) => {
      notifications.show({ title: before ? 'The list is changed' : 'The list is added', message: !l.enabled ? 'It is off, so nothing is held against it.' : l.isWeb ? (before && l.url === '' ? 'The hub goes on getting it.' : 'The hub gets it now.') : 'Every event from now on is held against it.' })
      close()
    },
  )
  const form = useForm({ defaultValues: valuesOf(before, entries), onSubmit: ({ value }) => save.mutate(listOf(value, before?.id ?? 0n, before?.enabled ?? true)) })
  const from = useStore(form.store, (s) => s.values.from)
  const url = useStore(form.store, (s) => s.values.url)
  const known = KNOWN.find((k) => k.url === url)
  const check = (name: keyof Values) => ({ onSubmit: () => problems(form.state.values, before)[name] })

  return (
    <form
      onSubmit={(e) => {
        e.preventDefault()
        void form.handleSubmit()
      }}
    >
      <Stack gap="md">
        {!before && (
          <form.Field name="from">
            {(field) => (
              <SegmentedControl
                aria-label="Where the list is from"
                fullWidth
                value={field.state.value}
                onChange={(v) => {
                  field.handleChange(v as From)
                  if (v === 'here' && isOffered(form.state.values.name)) {
                    form.setFieldValue('name', '')
                    form.setFieldValue('url', '')
                  }
                }}
                data={[{ value: 'web', label: 'Somebody publishes it' }, { value: 'here', label: 'I write it here' }]}
              />
            )}
          </form.Field>
        )}
        {!before && from === 'web' && (
          <Select
            label="List"
            description="One of these, or any other whose address you type below."
            placeholder="Another one"
            clearable
            data={KNOWN.map((k) => ({ value: k.url, label: k.name }))}
            value={known?.url ?? null}
            onChange={(v) => {
              const k = KNOWN.find((one) => one.url === v)
              // A name somebody typed stays.
              if (isOffered(form.state.values.name)) form.setFieldValue('name', k?.name ?? '')
              form.setFieldValue('url', k?.url ?? '')
              if (k) form.setFieldValue('hours', String(k.hours))
            }}
          />
        )}
        {!before && from === 'web' && known && <Text size="sm" c="dimmed">{known.about} <Anchor href={known.page} target="_blank" rel="noreferrer" size="sm">What they say of it</Anchor></Text>}
        <form.Field name="name" validators={check('name')}>
          {(field) => <TextInput label="Name" description="Alerts call it this." placeholder="Botnets" autoComplete="off" data-autofocus maxLength={MAX_NAME} value={field.state.value} onChange={(e) => field.handleChange(e.currentTarget.value)} error={field.state.meta.errors[0]} />}
        </form.Field>
        {from === 'web' ? (
          <>
            <form.Field name="url" validators={check('url')}>
              {(field) => (
                <TextInput
                  label="Address"
                  description={origin ? `Leave it empty to keep the one there is, at ${origin}.` : 'Of a text with an address, a network, a domain or the hash of a file in each line. CSV and JSON lines work too. If it has a key of yours in it, nobody is shown it again.'}
                  placeholder={origin ? KEPT : 'https://example.com/list.txt'}
                  autoComplete="off"
                  spellCheck={false}
                  maxLength={MAX_URL}
                  value={field.state.value}
                  onChange={(e) => field.handleChange(e.currentTarget.value)}
                  error={field.state.meta.errors[0]}
                />
              )}
            </form.Field>
            <form.Field name="hours">
              {(field) => <Select label="How often the hub gets it" data={rhythms(String(before?.hours || field.state.value))} allowDeselect={false} value={field.state.value} onChange={(v) => v !== null && field.handleChange(v)} />}
            </form.Field>
          </>
        ) : (
          <form.Field name="entries" validators={check('entries')}>
            {(field) => (
              <Textarea
                label="What is on it"
                description="An address, a network, a domain or the hash of a file in each line. A domain stands for all below it. What follows a # is a note."
                placeholder={'203.0.113.7 # guessed passwords in May\n198.51.100.0/24\nbad.example.com'}
                autosize
                minRows={6}
                maxRows={16}
                spellCheck={false}
                styles={{ input: { fontFamily: 'var(--mantine-font-family-monospace)' } }}
                maxLength={MAX_ENTRIES}
                value={field.state.value}
                onChange={(e) => field.handleChange(e.currentTarget.value)}
                error={field.state.meta.errors[0]}
              />
            )}
          </form.Field>
        )}
        {save.isError && <Alert color="red" title="The list is not saved" role="alert">{save.error.message}</Alert>}
        <Group justify="flex-end">
          <Button variant="default" onClick={close}>Cancel</Button>
          <Button type="submit" loading={save.isPending}>{before ? 'Save' : 'Add the list'}</Button>
        </Group>
      </Stack>
    </form>
  )
}

function Remove({ status, close }: { status: ThreatListStatus; close: () => void }) {
  const name = status.list?.name ?? ''
  const remove = useChange(
    () => threats.removeThreatList({ id: status.list?.id ?? 0n }, { timeoutMs: CHANGE_MS }),
    () => {
      notifications.show({ title: 'The list is removed', message: 'Events that are stored still say that they were on it.' })
      close()
    },
  )

  return (
    <Stack gap="md">
      <div>
        <Text fw={600} style={{ wordBreak: 'break-word' }}>{name}</Text>
        <Text size="sm" c="dimmed" style={{ wordBreak: 'break-word' }}>{sourceOf(status)}</Text>
      </div>
      <Text>What is on it raises no alert any more, unless another list has it too.</Text>
      {remove.isError && <Alert color="red" title="The list is not removed" role="alert">{remove.error.message}</Alert>}
      <Group justify="flex-end">
        <Button variant="default" onClick={close}>Cancel</Button>
        <Button color="red" loading={remove.isPending} onClick={() => remove.mutate(undefined)}>Remove {name}</Button>
      </Group>
    </Stack>
  )
}
