// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// Having a dashboard sent on a schedule, changing when or where, and removing
// that.

import { Alert, Button, Group, Modal, Select, SimpleGrid, Stack, Text, TextInput } from '@mantine/core'
import { notifications } from '@mantine/notifications'
import { Code as Status } from '@connectrpc/connect'
import { useForm, useStore } from '@tanstack/react-form'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Every, type Report } from '../gen/wardeon/v1/report_pb'
import { DASHBOARDS } from '../lib/dashboards'
import { call, channels, dashboards, reports } from '../lib/hub'
import { covers, DATES, DAYS, isGone, MAX_NAME, OFTEN, problems, reportOf, REPORTS, valuesOf, when, zones, type Values } from '../lib/reports'
import { CHANNELS } from './ChannelDialog'
import { TextLink } from './TextLink'

/** What the Reports page is asked to do, and to which report. */
export type Task = { do: 'add' } | { do: 'change' | 'remove'; report: Report }

const TITLE = { add: 'Add a report', change: 'Change a report', remove: 'Remove a report' }

export function ReportDialog({ task, close }: { task: Task | null; close: () => void }) {
  return (
    <Modal opened={task !== null} onClose={close} title={task && TITLE[task.do]} size="lg">
      {task?.do === 'add' && <Edit before={undefined} close={close} />}
      {task?.do === 'change' && <Edit before={task.report} close={close} />}
      {task?.do === 'remove' && <Remove report={task.report} close={close} />}
    </Modal>
  )
}

/** Runs a change and has the list of reports asked for again. */
export function useChange<T, R>(run: (input: T) => Promise<R>, onSuccess?: (result: R, input: T) => void) {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (input: T) => call(() => run(input), [Status.InvalidArgument]),
    onSuccess: (result, input) => {
      onSuccess?.(result, input)
      return client.invalidateQueries({ queryKey: REPORTS })
    },
  })
}

function Edit({ before, close }: { before: Report | undefined; close: () => void }) {
  const here = -new Date().getTimezoneOffset()
  const save = useChange(
    (r: Report) => reports.saveReport({ report: r }, { timeoutMs: 10_000 }),
    (_, r) => {
      notifications.show({ title: before ? 'The report is changed' : 'The report is added', message: r.enabled ? `It is sent ${when(r)}.` : 'It is off, so it is not sent.' })
      close()
    },
  )
  const form = useForm({ defaultValues: valuesOf(before, here), onSubmit: ({ value }) => save.mutate(reportOf(value, before)) })
  const every = useStore(form.store, (s) => s.values.every)
  const boards = useQuery({
    queryKey: [...DASHBOARDS, 'list'],
    queryFn: ({ signal }) => call(() => dashboards.listDashboards({}, { signal, timeoutMs: 10_000 })),
  })
  const ways = useQuery({
    queryKey: CHANNELS,
    // One may have been added in the other window.
    refetchOnWindowFocus: 'always',
    queryFn: ({ signal }) => call(() => channels.listChannels({}, { signal, timeoutMs: 10_000 })),
  })
  const boardList = boards.data?.dashboards.map((d) => ({ value: d.id, label: d.name }))
  const wayList = ways.data?.channels.flatMap(({ channel: c }) => (c ? [{ value: String(c.id), label: c.enabled ? c.name : `${c.name} (off)` }] : []))
  const isReady = boards.isSuccess && ways.isSuccess
  const choices = { dashboards: boardList, channels: wayList }
  const check = (name: keyof Values) => ({ onSubmit: () => problems(form.state.values, choices)[name] })
  // Said before anybody presses Save: it is why the report is being changed.
  const gone = (name: 'dashboard' | 'channel', all: typeof boardList) => (isGone(form.state.values[name], all) ? problems(form.state.values, choices)[name] : undefined)

  return (
    <form
      onSubmit={(e) => {
        e.preventDefault()
        void form.handleSubmit()
      }}
    >
      <Stack gap="md">
        <form.Field name="name" validators={check('name')}>
          {(field) => <TextInput label="Name" placeholder="Security, every week" autoComplete="off" data-autofocus maxLength={MAX_NAME} value={field.state.value} onChange={(e) => field.handleChange(e.currentTarget.value)} error={field.state.meta.errors[0]} />}
        </form.Field>
        <form.Field name="dashboard" validators={check('dashboard')}>
          {(field) => <Select label="Dashboard" placeholder={boards.isPending ? 'Loading dashboards…' : 'Choose a dashboard'} data={boardList ?? []} disabled={!boards.isSuccess} searchable allowDeselect={false} nothingFoundMessage="No such dashboard" value={isGone(field.state.value, boardList) ? null : field.state.value || null} onChange={(v) => v !== null && field.handleChange(v)} error={gone('dashboard', boardList) ?? field.state.meta.errors[0]} />}
        </form.Field>
        {boards.isError && <Alert color="red" title="The dashboards could not be loaded">{boards.error.message}</Alert>}
        <form.Field name="channel" validators={check('channel')}>
          {(field) => <Select label="Sent through" description="A channel of the page Notifications. An email shows the most." placeholder={ways.isPending ? 'Loading channels…' : 'Choose a channel'} data={wayList ?? []} disabled={!ways.isSuccess || wayList?.length === 0} allowDeselect={false} value={isGone(field.state.value, wayList) ? null : field.state.value || null} onChange={(v) => v !== null && field.handleChange(v)} error={gone('channel', wayList) ?? field.state.meta.errors[0]} />}
        </form.Field>
        {ways.isError && <Alert color="red" title="The channels could not be loaded">{ways.error.message}</Alert>}
        {wayList?.length === 0 && <Alert color="yellow" title="There is no channel yet">A report is sent through one. Add it on the page <TextLink to="/notifications" target="_blank" size="sm">Notifications</TextLink>; it can be for reports alone.</Alert>}
        <SimpleGrid cols={{ base: 1, sm: 2 }}>
          <form.Field name="every">
            {(field) => <Select label="How often" description={covers(every)} data={OFTEN} allowDeselect={false} value={field.state.value} onChange={(v) => v !== null && field.handleChange(v)} />}
          </form.Field>
          {every === String(Every.WEEK) && (
            <form.Field name="weekday">
              {(field) => <Select label="On" description="The day of the week." data={DAYS} allowDeselect={false} value={field.state.value} onChange={(v) => v !== null && field.handleChange(v)} />}
            </form.Field>
          )}
          {every === String(Every.MONTH) && (
            <form.Field name="monthday">
              {(field) => <Select label="On" description="The day of the month." data={DATES} allowDeselect={false} value={field.state.value} onChange={(v) => v !== null && field.handleChange(v)} />}
            </form.Field>
          )}
        </SimpleGrid>
        <SimpleGrid cols={{ base: 1, sm: 2 }}>
          <form.Field name="at" validators={check('at')}>
            {(field) => <TextInput type="time" label="At" description="The time of day." value={field.state.value} onChange={(e) => field.handleChange(e.currentTarget.value)} error={field.state.meta.errors[0]} />}
          </form.Field>
          <form.Field name="zone">
            {(field) => <Select label="Time zone" description="It stays so when clocks change for the summer." data={zones(field.state.value, here)} searchable allowDeselect={false} nothingFoundMessage="No such time zone" value={field.state.value} onChange={(v) => v !== null && field.handleChange(v)} />}
          </form.Field>
        </SimpleGrid>
        {save.isError && <Alert color="red" title="The report is not saved" role="alert">{save.error.message}</Alert>}
        <Group justify="flex-end">
          <Button variant="default" onClick={close}>Cancel</Button>
          <Button type="submit" disabled={!isReady} loading={save.isPending}>{before ? 'Save' : 'Add the report'}</Button>
        </Group>
      </Stack>
    </form>
  )
}

function Remove({ report: r, close }: { report: Report; close: () => void }) {
  const remove = useChange(
    () => reports.removeReport({ id: r.id }, { timeoutMs: 10_000 }),
    () => {
      notifications.show({ title: 'The report is removed', message: 'Its dashboard and its channel stay.' })
      close()
    },
  )

  return (
    <Stack gap="md">
      <div>
        <Text fw={600} style={{ wordBreak: 'break-word' }}>{r.name}</Text>
        <Text size="sm" c="dimmed">Sent {when(r)}</Text>
      </div>
      <Text>It is not sent any more. Its dashboard and its channel stay.</Text>
      {remove.isError && <Alert color="red" title="The report is not removed" role="alert">{remove.error.message}</Alert>}
      <Group justify="flex-end">
        <Button variant="default" onClick={close}>Cancel</Button>
        <Button color="red" loading={remove.isPending} onClick={() => remove.mutate(undefined)}>Remove {r.name}</Button>
      </Group>
    </Stack>
  )
}
