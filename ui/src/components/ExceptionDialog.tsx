// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// Making an exception of an alert, so that the same raises none again, and
// removing one.

import { ActionIcon, Alert, Button, Checkbox, Grid, Group, Input, Modal, Radio, Select, SimpleGrid, Stack, Text, Textarea, TextInput } from '@mantine/core'
import { notifications } from '@mantine/notifications'
import { Code as Status } from '@connectrpc/connect'
import { IconPlus, IconTrash } from '@tabler/icons-react'
import { useForm, useStore } from '@tanstack/react-form'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useRef } from 'react'
import { AlertStatus, Verdict, type Alert as Found } from '../gen/wardeon/v1/detection_pb'
import { Comparison, type Exception } from '../gen/wardeon/v1/exception_pb'
import type { Field } from '../gen/wardeon/v1/ingest_pb'
import { added, changed, COMPARISON, EMPTY, exceptionOf, hasEnded, LENGTHS, MAX_CONDITIONS, MAX_REASON, MAX_VALUE, problems, ruleOf, unsaid, valuesOf, words, type Length, type Values } from '../lib/exceptions'
import { call, exceptions } from '../lib/hub'
import { useWork } from './WorkDialog'

/** What is asked for: an exception made of an alert, or one removed. */
export type Task = { do: 'add'; alert: Found; fields: readonly Field[] } | { do: 'remove'; exception: Exception }

const TITLE = { add: 'Do not raise again', remove: 'Remove an exception' }

/** The query that lists the exceptions. */
export const EXCEPTIONS = ['exceptions']

const COMPARISONS = [Comparison.IS, Comparison.STARTS_WITH, Comparison.ENDS_WITH, Comparison.CONTAINS, Comparison.IN_NETWORK].map((c) => ({ value: String(c), label: COMPARISON[c] }))

export function ExceptionDialog({ task, close }: { task: Task | null; close: () => void }) {
  return (
    <Modal opened={task !== null} onClose={close} title={task && TITLE[task.do]} size="lg">
      {task?.do === 'add' && <Add alert={task.alert} fields={task.fields} close={close} />}
      {task?.do === 'remove' && <Remove exception={task.exception} close={close} />}
    </Modal>
  )
}

/**
 * Runs a change and has the list of exceptions asked for again. What it came
 * to is told even if the dialog was closed meanwhile.
 */
function useChange<T, R>(run: (input: T) => Promise<R>, onSuccess: (result: R, input: T) => void) {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (input: T) => call(() => run(input), [Status.InvalidArgument]),
    onSuccess: (result, input) => {
      onSuccess(result, input)
      return client.invalidateQueries({ queryKey: EXCEPTIONS })
    },
  })
}

interface AddProps {
  alert: Found
  fields: readonly Field[]
  close: () => void
}

function useExceptionForm(before: Values, save: (v: Values) => void) {
  return useForm({ defaultValues: before, onSubmit: ({ value }) => save(value) })
}
type ExceptionForm = ReturnType<typeof useExceptionForm>

/** Says what is wrong with one field when the form is sent. */
function check(form: Pick<ExceptionForm, 'state'>, name: string) {
  return { onSubmit: () => problems(form.state.values)[name] }
}

function Add({ alert: a, fields, close }: AddProps) {
  const isClosed = a.work?.status === AlertStatus.CLOSED
  const work = useWork()
  const save = useChange(
    // Gives why the alert is not closed, if it was to be: the exception is
    // added then all the same.
    async ({ exception, closes }: { exception: Exception; closes: boolean }) => {
      await exceptions.addException({ exception }, { timeoutMs: 10_000 })
      if (!closes) return ''
      return work.mutateAsync({ ids: [a.id], status: AlertStatus.CLOSED, verdict: Verdict.EXPECTED, note: exception.reason }).then(() => '', (e: Error) => e.message)
    },
    (why, { exception }) => {
      notifications.show({ title: 'The exception is added', message: added(exception.untilUnixNanos) })
      if (why !== '') notifications.show({ color: 'red', title: 'The alert is still open', message: `${why} Close it from its page.` })
      close()
    },
  )
  const form = useExceptionForm(valuesOf(a.about, fields, !isClosed), (v) => save.mutate({ exception: exceptionOf(v, a.ruleId), closes: v.closes }))
  const length = useStore(form.store, (s) => s.values.length)
  const open = unsaid(useStore(form.store, (s) => s.values.conditions), fields)

  return (
    <form
      onSubmit={(e) => {
        e.preventDefault()
        void form.handleSubmit()
      }}
    >
      <Stack gap="md">
        <div>
          <Text fw={600} style={{ wordBreak: 'break-word' }}>{a.title}</Text>
          <Text size="sm" c="dimmed">What is excepted is still stored and found. It raises no alert.</Text>
        </div>
        <form.Field name="isForEvery">
          {(field) => (
            <Radio.Group label="Which rule is quiet" value={field.state.value ? 'every' : 'one'} onChange={(v) => field.handleChange(v === 'every')}>
              <Stack gap="xs" mt="xs">
                <Radio data-autofocus value="one" label="Only this rule" description="Other rules still raise alerts about it." />
                <Radio value="every" label="Every rule" description="Whatever it does raises no alert. What Wardeon reports of itself still does." />
              </Stack>
            </Radio.Group>
          )}
        </form.Field>
        <Conditions form={form} fields={fields} />
        {open !== undefined && (
          <Alert color="yellow" title="This covers an attacker too">{open === 'address' ? 'No condition says which address it comes from.' : 'No condition says which host it is on.'} Whoever makes the other values the same raises no alert either.</Alert>
        )}
        <SimpleGrid cols={{ base: 1, sm: 2 }}>
          <form.Field name="length">
            {(field) => <Select label="How long" data={LENGTHS} allowDeselect={false} value={field.state.value} onChange={(v) => field.handleChange(v as Length)} />}
          </form.Field>
          {length === 'day' && (
            <form.Field name="day" validators={check(form, 'day')}>
              {(field) => <TextInput type="date" label="Last day" value={field.state.value} onChange={(e) => field.handleChange(e.currentTarget.value)} error={field.state.meta.errors[0]} />}
            </form.Field>
          )}
        </SimpleGrid>
        <form.Field name="reason" validators={check(form, 'reason')}>
          {(field) => (
            <Textarea
              label="Why"
              description="Everybody who can sign in can read it."
              placeholder="Our own scanner, every night at 2"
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
        {!isClosed && (
          <form.Field name="closes">
            {(field) => <Checkbox label="Close this alert as expected" description="With the reason above as its note." checked={field.state.value} onChange={(e) => field.handleChange(e.currentTarget.checked)} />}
          </form.Field>
        )}
        {save.isError && <Alert color="red" title="The exception is not added" role="alert">{save.error.message}</Alert>}
        <Group justify="flex-end">
          <Button variant="default" onClick={close}>Cancel</Button>
          <Button type="submit" loading={save.isPending}>Add the exception</Button>
        </Group>
      </Stack>
    </form>
  )
}

/** What has to hold, a line each, with the values of the alert to begin with. */
function Conditions({ form, fields }: { form: ExceptionForm; fields: readonly Field[] }) {
  const names = fields.map((f) => f.name)
  const group = useRef<HTMLDivElement>(null)

  return (
    <form.Field name="conditions" mode="array">
      {(all) => {
        // The button that was pressed is gone then, and the keyboard would
        // start again at the top of the page.
        const remove = (i: number) => {
          void all.removeValue(i)
          group.current?.focus()
        }
        return (
          <Input.Wrapper label="When all of this holds" labelElement="div">
            <Stack gap="xs" mt="xs" role="group" aria-label="When all of this holds" ref={group} tabIndex={-1}>
              {all.state.value.map((row, i) => (
                <Grid key={i} gap="xs">
                  <Grid.Col span={{ base: 12, sm: 4 }}>
                    <form.Field name={`conditions[${i}].field`} validators={check(form, `conditions[${i}].field`)}>
                      {(field) => (
                        <Select aria-label={`Field ${i + 1}`} placeholder="Field" data={names} searchable={names.length > 10} nothingFoundMessage="The event has no such field" allowDeselect={false} value={field.state.value === '' ? null : field.state.value} onChange={(v) => all.replaceValue(i, changed(row, { field: v ?? '' }, fields))} error={field.state.meta.errors[0]} />
                      )}
                    </form.Field>
                  </Grid.Col>
                  <Grid.Col span={{ base: 12, sm: 3 }}>
                    <Select aria-label={`Comparison ${i + 1}`} data={COMPARISONS} allowDeselect={false} value={String(row.comparison)} onChange={(v) => all.replaceValue(i, changed(row, { comparison: Number(v) as Comparison }, fields))} />
                  </Grid.Col>
                  <Grid.Col span="auto">
                    <form.Field name={`conditions[${i}].value`} validators={check(form, `conditions[${i}].value`)}>
                      {(field) => (
                        <TextInput aria-label={`Value ${i + 1}`} placeholder="Value" autoComplete="off" spellCheck={false} maxLength={MAX_VALUE} value={field.state.value} onChange={(e) => field.handleChange(e.currentTarget.value)} error={field.state.meta.errors[0]} />
                      )}
                    </form.Field>
                  </Grid.Col>
                  {all.state.value.length > 1 && (
                    <Grid.Col span="content">
                      <ActionIcon variant="subtle" color="gray" size="input-sm" aria-label={`Remove condition ${i + 1}`} onClick={() => remove(i)}><IconTrash size={16} aria-hidden /></ActionIcon>
                    </Grid.Col>
                  )}
                </Grid>
              ))}
              {all.state.value.length < Math.min(MAX_CONDITIONS, names.length) && (
                <Group>
                  <Button variant="default" leftSection={<IconPlus size={16} aria-hidden />} onClick={() => all.pushValue(EMPTY)}>Add a condition</Button>
                </Group>
              )}
            </Stack>
          </Input.Wrapper>
        )
      }}
    </form.Field>
  )
}

function Remove({ exception: e, close }: { exception: Exception; close: () => void }) {
  const isOn = e.problem === '' && !hasEnded(e)
  const remove = useChange(
    () => exceptions.removeException({ id: e.id }, { timeoutMs: 10_000 }),
    () => {
      notifications.show({ title: 'The exception is removed', message: isOn ? 'What it covered raises alerts again.' : 'It held nothing back any more.' })
      close()
    },
  )

  return (
    <Stack gap="md">
      <div>
        <Text fw={600} style={{ wordBreak: 'break-word' }}>{ruleOf(e)}</Text>
        {e.conditions.map((c, i) => <Text key={i} size="sm" ff="monospace" style={{ wordBreak: 'break-word' }}>{i > 0 && 'and '}{words(c)}</Text>)}
      </div>
      <Text>{isOn ? 'This raises alerts again from now on. What was held back before stays without one.' : 'It holds nothing back any more, so this only takes it off the list.'}</Text>
      {remove.isError && <Alert color="red" title="The exception is not removed" role="alert">{remove.error.message}</Alert>}
      <Group justify="flex-end">
        <Button variant="default" onClick={close}>Cancel</Button>
        <Button color="red" loading={remove.isPending} onClick={() => remove.mutate(undefined)}>Remove the exception</Button>
      </Group>
    </Stack>
  )
}
