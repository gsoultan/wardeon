// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// Writing one panel of a dashboard, with a look at what it shows before it is
// kept. What it is changed to is saved with the dashboard.

import { Autocomplete, Button, Checkbox, Group, Modal, Select, SimpleGrid, Stack, Text, TextInput } from '@mantine/core'
import { useForm, useStore } from '@tanstack/react-form'
import { useState } from 'react'
import { Look, type Panel } from '../gen/wardeon/v1/dashboard_pb'
import { asks, GROUPS, LOOKS, MAX_NAME, MAX_SEARCH, MEASURES, NUMBERS, panelOf, problems, relooked, SUBJECTS, valuesOf, type Values } from '../lib/dashboards'
import { LEVELS } from '../lib/work'
import { PanelView } from './PanelView'

/** Which panel is written: a new one, or the one at a place. */
export type Task = { at: number; panel: Panel | undefined }

interface Props {
  task: Task | null
  /** Another dialog is open over it, and the keyboard is its own. */
  isCovered: boolean
  close: () => void
  done: (at: number, panel: Panel) => void
}

export function PanelDialog({ task, isCovered, close, done }: Props) {
  return (
    <Modal opened={task !== null} closeOnEscape={!isCovered} trapFocus={!isCovered} onClose={close} title={task?.panel === undefined ? 'Add a panel' : 'Change a panel'} size="lg">
      {task !== null && <Edit before={task.panel} close={close} done={(p) => { done(task.at, p); close() }} />}
    </Modal>
  )
}

function Edit({ before, close, done }: { before: Panel | undefined; close: () => void; done: (p: Panel) => void }) {
  const [tried, attempt] = useState<{ values: Values; panel: Panel } | null>(null)
  const form = useForm({ defaultValues: valuesOf(before), onSubmit: ({ value }) => done(panelOf(value)) })
  const values = useStore(form.store, (s) => s.values)
  const is = asks(values)
  const check = (name: keyof Values) => ({ onSubmit: () => problems(form.state.values)[name] })
  const look = async () => {
    // It can be looked at before it has a title.
    for (const name of ['search', 'by', 'field', 'limit'] as const) await form.validateField(name, 'submit')
    const now = form.state.values
    const { title: _, ...wrong } = problems(now)
    if (Object.keys(wrong).length === 0) attempt({ values: now, panel: panelOf({ ...now, title: now.title.trim() || 'Preview' }) })
  }
  const submit = async () => {
    // What was wrong at the last look may not be any more.
    await form.validateAllFields('submit')
    if (Object.keys(problems(form.state.values)).length === 0) void form.handleSubmit()
  }

  const limit = (
    <form.Field name="limit" validators={check('limit')}>
      {(field) => <TextInput label="Show at most" inputMode="numeric" autoComplete="off" maxLength={2} value={field.state.value} onChange={(e) => field.handleChange(e.currentTarget.value.trim())} error={field.state.meta.errors[0]} />}
    </form.Field>
  )

  return (
    <form
      onSubmit={(e) => {
        e.preventDefault()
        e.stopPropagation()
        void submit()
      }}
    >
      <Stack gap="md">
        <form.Field name="title" validators={check('title')}>
          {(field) => <TextInput label="Title" placeholder="Failed sign-ins by address" autoComplete="off" data-autofocus maxLength={MAX_NAME} value={field.state.value} onChange={(e) => field.handleChange(e.currentTarget.value)} error={field.state.meta.errors[0]} />}
        </form.Field>
        <SimpleGrid cols={{ base: 1, sm: 2 }}>
          <Select label="Shown as" data={LOOKS} allowDeselect={false} value={values.look} onChange={(v) => { if (v !== null) { const next = relooked(values, v); form.setFieldValue('look', next.look); form.setFieldValue('limit', next.limit) } }} />
          {is.subject && (
            <form.Field name="subject">
              {(field) => <Select label="Of" data={SUBJECTS} allowDeselect={false} value={field.state.value} onChange={(v) => v !== null && field.handleChange(v)} />}
            </form.Field>
          )}
        </SimpleGrid>
        {is.search ? (
          <form.Field name="search" validators={check('search')}>
            {(field) => <TextInput label="Only events that match" description="Written as on the Search page. Empty for all." placeholder="event.category = authentication and event.outcome = failure" styles={{ input: { fontFamily: 'var(--mantine-font-family-monospace)' } }} autoComplete="off" spellCheck={false} maxLength={MAX_SEARCH} value={field.state.value} onChange={(e) => field.handleChange(e.currentTarget.value)} error={field.state.meta.errors[0]} />}
          </form.Field>
        ) : (
          <form.Field name="minSeverity">
            {(field) => <Select label="Severity" data={LEVELS} allowDeselect={false} value={field.state.value} onChange={(v) => v !== null && field.handleChange(v)} />}
          </form.Field>
        )}
        {(is.by || is.measure) && (
          <SimpleGrid cols={{ base: 1, sm: 2 }}>
            {is.measure && (
              <form.Field name="measure">
                {(field) => <Select label="What is told" data={MEASURES} allowDeselect={false} value={field.state.value} onChange={(v) => v !== null && field.handleChange(v)} />}
              </form.Field>
            )}
            {is.field && (
              <form.Field name="field" validators={check('field')}>
                {(field) => <Autocomplete label="Field with the numbers" placeholder="source.bytes" data={[...NUMBERS]} autoComplete="off" spellCheck={false} value={field.state.value} onChange={field.handleChange} error={field.state.meta.errors[0]} />}
              </form.Field>
            )}
            {is.by && (
              <form.Field name="by" validators={check('by')}>
                {(field) => <Autocomplete label="For each" placeholder={values.look === String(Look.TIME) ? 'Empty for all together' : 'source.ip'} data={[...GROUPS[is.search ? 'events' : 'alerts']]} autoComplete="off" spellCheck={false} value={field.state.value} onChange={field.handleChange} error={field.state.meta.errors[0]} />}
              </form.Field>
            )}
            {is.limit && limit}
          </SimpleGrid>
        )}
        {is.limit && !is.by && <SimpleGrid cols={{ base: 1, sm: 2 }}>{limit}</SimpleGrid>}
        <form.Field name="isWide">
          {(field) => <Checkbox label="As wide as the page" checked={field.state.value} onChange={(e) => field.handleChange(e.currentTarget.checked)} />}
        </form.Field>
        {tried !== null && tried.values !== values && <Text size="sm" c="dimmed" role="status">It was changed since the preview.</Text>}
        {tried !== null && tried.values === values && <PanelView panel={tried.panel} />}
        <Group justify="flex-end">
          <Button variant="default" onClick={close}>Cancel</Button>
          <Button variant="default" onClick={() => void look()}>Preview</Button>
          <Button type="submit">{before === undefined ? 'Add the panel' : 'Change the panel'}</Button>
        </Group>
      </Stack>
    </form>
  )
}
