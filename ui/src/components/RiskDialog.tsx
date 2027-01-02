// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// Deciding to live with what a check finds, and taking that back.

import { Alert, Button, Group, Modal, Radio, Stack, Text, Textarea } from '@mantine/core'
import { notifications } from '@mantine/notifications'
import { Code as Status } from '@connectrpc/connect'
import { useForm } from '@tanstack/react-form'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import type { AcceptedRisk, Check } from '../gen/wardeon/v1/configuration_pb'
import { CONFIGURATION } from '../lib/configuration'
import { MAX_REASON } from '../lib/exceptions'
import { call, configuration } from '../lib/hub'

/** What is asked for: to live with what a check finds on a host, or no longer. */
export type Task = { do: 'accept'; check: Check; host: string } | { do: 'remove'; check: Check; risk: AcceptedRisk }

const TITLE = { accept: 'Accept the risk', remove: 'No longer accept the risk' }

export function RiskDialog({ task, close }: { task: Task | null; close: () => void }) {
  return (
    <Modal opened={task !== null} onClose={close} title={task && TITLE[task.do]} size="lg">
      {task?.do === 'accept' && <Accept check={task.check} host={task.host} close={close} />}
      {task?.do === 'remove' && <Remove check={task.check} risk={task.risk} close={close} />}
    </Modal>
  )
}

/** Runs a change and has everything about the checks asked for again. */
function useChange<T, R>(run: (input: T) => Promise<R>, onSuccess: (input: T) => void) {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (input: T) => call(() => run(input), [Status.InvalidArgument]),
    onSuccess: (_, input) => {
      onSuccess(input)
      return client.invalidateQueries({ queryKey: CONFIGURATION })
    },
  })
}

function Accept({ check: c, host, close }: { check: Check; host: string; close: () => void }) {
  const save = useChange(
    (v: { isForEvery: boolean; reason: string }) => configuration.acceptRisk({ risk: { checkId: c.id, host: v.isForEvery ? '' : host, reason: v.reason.trim() } }, { timeoutMs: 10_000 }),
    ({ isForEvery }) => {
      notifications.show({ title: 'The risk is accepted', message: `The check no longer counts against ${isForEvery ? 'any host' : host}.` })
      close()
    },
  )
  const form = useForm({ defaultValues: { isForEvery: false, reason: '' }, onSubmit: ({ value }) => save.mutate(value) })

  return (
    <form
      onSubmit={(e) => {
        e.preventDefault()
        void form.handleSubmit()
      }}
    >
      <Stack gap="md">
        <div>
          <Text fw={600} style={{ wordBreak: 'break-word' }}>{c.title}</Text>
          <Text size="sm" c="dimmed">It is still checked and shown. It does not count as failed, and raises no alert.</Text>
        </div>
        <form.Field name="isForEvery">
          {(field) => (
            <Radio.Group label="Where" value={field.state.value ? 'every' : 'one'} onChange={(v) => field.handleChange(v === 'every')}>
              <Stack gap="xs" mt="xs">
                <Radio data-autofocus value="one" label="Only on this host" description={host} />
                <Radio value="every" label="On every host" description="Those that are added later too." />
              </Stack>
            </Radio.Group>
          )}
        </form.Field>
        <form.Field name="reason" validators={{ onSubmit: ({ value }) => (value.trim() === '' ? 'Write why, for whoever reads it later.' : undefined) }}>
          {(field) => (
            <Textarea
              label="Why"
              description="Everybody who can sign in can read it."
              placeholder="The gateway in front of it does this"
              autosize
              minRows={2}
              maxRows={6}
              maxLength={MAX_REASON}
              value={field.state.value}
              onChange={(e) => field.handleChange(e.currentTarget.value)}
              error={field.state.meta.errors[0]}
            />
          )}
        </form.Field>
        {save.isError && <Alert color="red" title="The risk is not accepted" role="alert">{save.error.message}</Alert>}
        <Group justify="flex-end">
          <Button variant="default" onClick={close}>Cancel</Button>
          <Button type="submit" loading={save.isPending}>Accept the risk</Button>
        </Group>
      </Stack>
    </form>
  )
}

function Remove({ check: c, risk, close }: { check: Check; risk: AcceptedRisk; close: () => void }) {
  const remove = useChange(
    () => configuration.removeAcceptedRisk({ id: risk.id }, { timeoutMs: 10_000 }),
    () => {
      notifications.show({ title: 'The risk is no longer accepted', message: 'Where the check fails, it counts again.' })
      close()
    },
  )

  return (
    <Stack gap="md">
      <div>
        <Text fw={600} style={{ wordBreak: 'break-word' }}>{c.title}</Text>
        <Text size="sm" style={{ wordBreak: 'break-word' }}>{risk.host === '' ? 'On every host' : `On ${risk.host}`}</Text>
      </div>
      <Text>Where this check fails, it counts against the host again from now on. That alone raises no alert.</Text>
      {remove.isError && <Alert color="red" title="The risk is still accepted" role="alert">{remove.error.message}</Alert>}
      <Group justify="flex-end">
        <Button variant="default" onClick={close}>Cancel</Button>
        <Button color="red" loading={remove.isPending} onClick={() => remove.mutate(undefined)}>No longer accept it</Button>
      </Group>
    </Stack>
  )
}
