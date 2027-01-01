// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// Adding something that sends its log as syslog, changing it, and removing it.

import { Alert, Button, Checkbox, Group, Modal, Select, Stack, Text, TextInput } from '@mantine/core'
import { notifications } from '@mantine/notifications'
import { Code as Status } from '@connectrpc/connect'
import { useForm } from '@tanstack/react-form'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import type { DeviceSettings, UnknownSender } from '../gen/wardeon/v1/device_pb'
import { MAX_NAME } from '../lib/agents'
import { MAX_FROM_TEXT, problems, settingsOf, silences, valuesOf, type Values } from '../lib/devices'
import { call, devices } from '../lib/hub'

/** What the Devices page is asked to do: with somebody who sends already, or with a device. */
export type Task = { do: 'add'; sender?: UnknownSender } | { do: 'change' | 'remove'; device: DeviceSettings }

const TITLE = { add: 'Add a device', change: 'Change a device', remove: 'Remove a device' }

/** The query that lists the devices. */
export const DEVICES = ['devices']

interface Props {
  task: Task | null
  /** Where devices send to, or nothing if none reaches the hub. */
  where: string
  close: () => void
}

export function DeviceDialog({ task, where, close }: Props) {
  return (
    <Modal opened={task !== null} onClose={close} title={task && TITLE[task.do]} size="lg">
      {task?.do === 'add' && <Edit sender={task.sender} where={where} close={close} />}
      {task?.do === 'change' && <Edit before={task.device} where={where} close={close} />}
      {task?.do === 'remove' && <Remove device={task.device} close={close} />}
    </Modal>
  )
}

/**
 * Runs a change and has the list of devices asked for again. What it came to
 * is told even if the dialog was closed meanwhile.
 */
function useChange<T, R>(run: (input: T) => Promise<R>, onSuccess: (input: T) => void) {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (input: T) => call(() => run(input), [Status.InvalidArgument]),
    onSuccess: (_, input) => {
      onSuccess(input)
      return client.invalidateQueries({ queryKey: DEVICES })
    },
  })
}

interface EditProps {
  before?: DeviceSettings
  sender?: UnknownSender | undefined
  where: string
  close: () => void
}

function Edit({ before, sender, where, close }: EditProps) {
  const save = useChange(
    async (device: DeviceSettings) => {
      await (before ? devices.changeDevice({ device }, { timeoutMs: 10_000 }) : devices.addDevice({ device }, { timeoutMs: 10_000 }))
    },
    (d) => {
      if (before) notifications.show({ title: 'The device is changed', message: `This goes for what ${d.name} sends from now on.` })
      else if (sender) notifications.show({ title: 'The device is added', message: `What ${d.name} sends from now on is stored.` })
      else notifications.show({ title: 'The device is added', message: where === '' ? 'The hub takes its log once devices can reach it.' : `Have ${d.name} send its log to this hub as syslog, on ${where}.` })
      close()
    },
  )
  const form = useForm({ defaultValues: valuesOf(before, sender?.address), onSubmit: ({ value }) => save.mutate(settingsOf(value)) })
  const check = (name: keyof Values) => ({ onSubmit: () => problems(form.state.values)[name] })

  return (
    <form
      onSubmit={(e) => {
        e.preventDefault()
        void form.handleSubmit()
      }}
    >
      <Stack gap="md">
        {before ? (
          <div>
            <Text fw={600} style={{ wordBreak: 'break-all' }}>{before.name}</Text>
            <Text size="sm" c="dimmed">Its name stays, since its events are stored under it.</Text>
          </div>
        ) : (
          <form.Field name="name" validators={check('name')}>
            {(field) => (
              <TextInput
                label="Name"
                description="Its events carry this name, whatever it calls itself."
                placeholder="fw-office"
                autoComplete="off"
                spellCheck={false}
                data-autofocus
                maxLength={MAX_NAME}
                value={field.state.value}
                onChange={(e) => field.handleChange(e.currentTarget.value)}
                error={field.state.meta.errors[0]}
              />
            )}
          </form.Field>
        )}
        <form.Field name="from" validators={check('from')}>
          {(field) => (
            <TextInput
              label="Sends from"
              description="Its address, or a network if that changes. Where two devices fit, it is the one with the smaller network. Put a comma between several addresses."
              placeholder="10.0.0.1"
              autoComplete="off"
              spellCheck={false}
              data-autofocus={before ? true : undefined}
              maxLength={MAX_FROM_TEXT}
              value={field.state.value}
              onChange={(e) => field.handleChange(e.currentTarget.value)}
              error={field.state.meta.errors[0]}
            />
          )}
        </form.Field>
        <form.Field name="silentAfter">
          {(field) => (
            <Select
              label="Raise an alert when it sends nothing"
              description="Turning the log off is what somebody does first who got into a firewall. Choose a time longer than its usual pauses."
              data={silences(valuesOf(before).silentAfter)}
              allowDeselect={false}
              value={field.state.value}
              onChange={(v) => field.handleChange(v ?? '0')}
            />
          )}
        </form.Field>
        <form.Field name="relay">
          {(field) => <Checkbox label="It passes on the lines of others" description="As a syslog server does. Each event is then of the host its line names, and this device can name any." checked={field.state.value} onChange={(e) => field.handleChange(e.currentTarget.checked)} />}
        </form.Field>
        {save.isError && <Alert color="red" title={before ? 'The device is not changed' : 'The device is not added'} role="alert">{save.error.message}</Alert>}
        <Group justify="flex-end">
          <Button variant="default" onClick={close}>Cancel</Button>
          <Button type="submit" loading={save.isPending}>{before ? 'Save' : 'Add device'}</Button>
        </Group>
      </Stack>
    </form>
  )
}

function Remove({ device: { name }, close }: { device: DeviceSettings; close: () => void }) {
  const remove = useChange(
    () => devices.removeDevice({ name }, { timeoutMs: 10_000 }),
    () => {
      notifications.show({ title: 'The device is removed', message: `The events ${name} sent stay.` })
      close()
    },
  )

  return (
    <Stack gap="md">
      <Text>The hub throws away what <Text span fw={600}>{name}</Text> sends from now on, and no rule sees it, unless its address is in the network of another device. The events it sent stay.</Text>
      {remove.isError && <Alert color="red" title="The device is not removed" role="alert">{remove.error.message}</Alert>}
      <Group justify="flex-end">
        <Button variant="default" onClick={close}>Cancel</Button>
        <Button color="red" loading={remove.isPending} onClick={() => remove.mutate(undefined)}>Remove {name}</Button>
      </Group>
    </Stack>
  )
}
