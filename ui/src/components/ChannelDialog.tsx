// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// Adding a place where alerts are sent, changing one, and removing one.

import { Alert, Button, Code, CopyButton, Group, Loader, Modal, SegmentedControl, Select, SimpleGrid, Stack, Text, TextInput } from '@mantine/core'
import { Code as Status } from '@connectrpc/connect'
import { useForm, useStore } from '@tanstack/react-form'
import { useMutation, useQueryClient, type UseMutationResult } from '@tanstack/react-query'
import { useState } from 'react'
import { Severity } from '../gen/wardeon/v1/ingest_pb'
import type { Channel } from '../gen/wardeon/v1/notify_pb'
import { channelOf, hasPassword, KIND, leadsElsewhere, MAX_CHANNEL_NAME, MAX_URL, problems, valuesOf, which, type Kind, type Values } from '../lib/channels'
import { call, channels } from '../lib/hub'
import { EmailFields, TelegramFields, WebhookFields } from './ChannelFields'

/** What the Notifications page is asked to do, and to which channel. */
export type Task = { do: 'add' } | { do: 'change' | 'remove'; channel: Channel }

const TITLE = { add: 'Add a channel', change: 'Change a channel', remove: 'Remove a channel' }

/** The query that lists the channels. */
export const CHANNELS = ['channels']

/** The choice of a channel that is told of no alert. */
const NONE = 'none'

const GETS = [...[Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL].map((s) => ({ value: String(s), label: which(s) })), { value: NONE, label: 'none, only reports' }]

/** Mail has a minute to be taken, and the hub says why it was not. */
const TEST_MS = 75_000

export function ChannelDialog({ task, close }: { task: Task | null; close: () => void }) {
  return (
    // A key is shown once, so a stray click must not take it away.
    <Modal opened={task !== null} onClose={close} title={task && TITLE[task.do]} size="lg" closeOnClickOutside={false} closeOnEscape={false}>
      {task?.do === 'add' && <Edit before={undefined} close={close} />}
      {task?.do === 'change' && <Edit before={task.channel} close={close} />}
      {task?.do === 'remove' && <Remove channel={task.channel} close={close} />}
    </Modal>
  )
}

/** Runs a change and has the list of channels asked for again. */
export function useChange<T, R>(run: (input: T) => Promise<R>, onSuccess?: (result: R, input: T) => void) {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (input: T) => call(() => run(input), [Status.InvalidArgument]),
    onSuccess: (result, input) => {
      onSuccess?.(result, input)
      return client.invalidateQueries({ queryKey: CHANNELS })
    },
  })
}

/** Sends a test through a channel, and waits for it to be taken. */
export function useTest(onSuccess?: (c: Pick<Channel, 'id' | 'name'>) => void) {
  const client = useQueryClient()
  return useMutation({
    mutationFn: ({ id }: Pick<Channel, 'id' | 'name'>) => call(() => channels.testChannel({ id }, { timeoutMs: TEST_MS }), [Status.FailedPrecondition, Status.NotFound, Status.ResourceExhausted]),
    onSuccess: (_, c) => {
      onSuccess?.(c)
      return client.invalidateQueries({ queryKey: CHANNELS })
    },
  })
}

/** The form of a channel. `before` is the one there is, if it is not a new one. */
function useChannelForm(before: Channel | undefined, save: (v: Values) => void) {
  return useForm({
    defaultValues: valuesOf(before, window.location.origin),
    validators: {
      onSubmit: ({ value }) => {
        const fields = problems(value, before)
        return Object.keys(fields).length === 0 ? undefined : { fields }
      },
    },
    onSubmit: ({ value }) => save(value),
  })
}
export type ChannelForm = ReturnType<typeof useChannelForm>

function Edit({ before, close }: { before: Channel | undefined; close: () => void }) {
  // What the hub has stored of this form, once it has.
  const [saved, setSaved] = useState<{ id: bigint; name: string; key: string } | null>(null)
  const [editing, setEditing] = useState(true)
  const test = useTest()
  const save = useChange(
    (v: Values) => channels.setChannel({ channel: channelOf(v, saved?.id ?? before?.id ?? 0n, before?.enabled ?? true) }, { timeoutMs: 10_000 }),
    ({ id, signingSecret }, v) => {
      if (before && !saved && !leadsElsewhere(v, before)) return close()
      const now = { id, name: v.name.trim(), key: signingSecret || (saved?.key ?? '') }
      setSaved(now)
      setEditing(false)
      test.reset()
      // Who checks signatures has to have the key first.
      if (signingSecret === '') test.mutate(now)
    },
  )
  const form = useChannelForm(before, save.mutate)
  const kind = useStore(form.store, (s) => s.values.kind)
  const onlyReports = useStore(form.store, (s) => s.values.onlyReports)
  if (saved && !editing) return <Saved kind={kind} secret={saved.key} test={test} again={() => test.mutate(saved)} change={() => setEditing(true)} close={close} />

  return (
    <form
      onSubmit={(e) => {
        e.preventDefault()
        void form.handleSubmit()
      }}
    >
      <Stack gap="md">
        {!before && !saved && (
          <form.Field name="kind">
            {(field) => (
              <SegmentedControl
                aria-label="Kind of channel"
                fullWidth
                value={field.state.value}
                onChange={(v) => field.handleChange(v as Kind)}
                data={(Object.keys(KIND) as Kind[]).map((k) => ({ value: k, label: KIND[k] }))}
              />
            )}
          </form.Field>
        )}
        <form.Field name="name">
          {(field) => (
            <TextInput
              label="Name"
              placeholder="On-call phone"
              autoComplete="off"
              data-autofocus
              maxLength={MAX_CHANNEL_NAME}
              value={field.state.value}
              onChange={(e) => field.handleChange(e.currentTarget.value)}
              error={field.state.meta.errors[0]}
            />
          )}
        </form.Field>
        {kind === 'telegram' && <TelegramFields form={form} id={before?.id} />}
        {kind === 'email' && <EmailFields form={form} isKept={hasPassword(before)} />}
        {kind === 'webhook' && <WebhookFields form={form} before={before} />}
        <SimpleGrid cols={{ base: 1, sm: 2 }}>
          <form.Field name="minSeverity">
            {(field) => (
              <Select
                label="Alerts it gets"
                data={GETS}
                allowDeselect={false}
                value={onlyReports ? NONE : String(field.state.value)}
                onChange={(v) => {
                  form.setFieldValue('onlyReports', v === NONE)
                  if (v !== NONE) field.handleChange(Number(v))
                }}
              />
            )}
          </form.Field>
          <form.Field name="consoleUrl">
            {(field) => (
              <TextInput
                label="Address of this console"
                description="Messages link to it. Empty for no links."
                inputWrapperOrder={['label', 'input', 'description', 'error']}
                autoComplete="off"
                spellCheck={false}
                maxLength={MAX_URL}
                value={field.state.value}
                onChange={(e) => field.handleChange(e.currentTarget.value)}
                error={field.state.meta.errors[0]}
              />
            )}
          </form.Field>
        </SimpleGrid>
        {save.isError && <Alert color="red" title="The channel is not saved" role="alert">{save.error.message}</Alert>}
        <Group justify="flex-end">
          <Button variant="default" onClick={close}>Cancel</Button>
          <Button type="submit" loading={save.isPending}>{before || saved ? 'Save' : 'Add channel'}</Button>
        </Group>
      </Stack>
    </form>
  )
}

interface SavedProps {
  kind: Kind
  /** What a webhook's receiver checks signatures with, while it can be shown. */
  secret: string
  test: Pick<UseMutationResult, 'isPending' | 'isError' | 'isSuccess' | 'error'>
  again: () => void
  change: () => void
  close: () => void
}

/** The channel is stored: its key, and whether a test arrives. */
function Saved({ kind, secret, test, again, change, close }: SavedProps) {
  return (
    <Stack gap="md">
      {secret !== '' && (
        <>
          <Text>With this key the receiver checks that a message comes from this hub, as standardwebhooks.com says. Give it the key, then send a test.</Text>
          <Code block style={{ whiteSpace: 'pre-wrap', wordBreak: 'break-all' }}>{secret}</Code>
          <Alert color="gray" title="The key is not shown again">If it is lost, remove the channel and add it again.</Alert>
        </>
      )}
      {test.isPending && <Group gap="xs" role="status"><Loader size="xs" /><Text>The channel is saved. Sending a test…</Text></Group>}
      {test.isError && <Alert color="red" title="The channel is saved, but the test did not arrive" role="alert">{test.error?.message}</Alert>}
      {test.isSuccess && (
        <Alert color="teal" title="The channel is saved, and the test was sent" role="status">
          {kind === 'email' ? 'The mail server took it. Check that it arrives, and not among the spam.' : kind === 'telegram' ? 'It is in the chat now.' : 'The receiver took it.'}
        </Alert>
      )}
      <Group justify="flex-end">
        {secret !== '' && (
          <CopyButton value={secret}>
            {({ copied, copy }) => <Button variant="default" onClick={copy}>{copied ? 'Copied' : 'Copy the key'}</Button>}
          </CopyButton>
        )}
        {test.isError && <Button variant="default" onClick={change}>Change the channel</Button>}
        <Button variant="default" loading={test.isPending} onClick={again}>{test.isError || test.isSuccess ? 'Send another test' : 'Send a test'}</Button>
        <Button onClick={close}>{secret === '' ? 'Done' : 'I have the key'}</Button>
      </Group>
    </Stack>
  )
}

function Remove({ channel, close }: { channel: Channel; close: () => void }) {
  const remove = useChange(() => channels.deleteChannel({ id: channel.id }, { timeoutMs: 10_000 }), close)

  return (
    <Stack gap="md">
      <Text><Text span fw={600}>{channel.name}</Text> gets no more alerts and no more reports{channel.enabled && ', and a last message there says so'}. Alerts stay in the console, and a report that is sent through it needs another channel.</Text>
      {remove.isError && <Alert color="red" title="The channel is not removed" role="alert">{remove.error.message}</Alert>}
      <Group justify="flex-end">
        <Button variant="default" onClick={close}>Cancel</Button>
        <Button color="red" loading={remove.isPending} onClick={() => remove.mutate(undefined)}>Remove {channel.name}</Button>
      </Group>
    </Stack>
  )
}
