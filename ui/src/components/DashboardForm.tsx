// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// A dashboard as it is written: its name, and its panels in their order.

import { ActionIcon, Alert, Button, Card, Group, Input, Menu, Modal, Stack, Text, Textarea, TextInput } from '@mantine/core'
import { notifications } from '@mantine/notifications'
import { Code as Status } from '@connectrpc/connect'
import { IconArrowDown, IconArrowUp, IconDotsVertical, IconPencil, IconPlus, IconTrash } from '@tabler/icons-react'
import { useForm } from '@tanstack/react-form'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useBlocker, useNavigate } from '@tanstack/react-router'
import { useRef, useState } from 'react'
import type { Dashboard, Panel } from '../gen/wardeon/v1/dashboard_pb'
import { afresh, dashboardOf, MAX_ABOUT, MAX_NAME, MAX_PANELS, moved, words } from '../lib/dashboards'
import { call, dashboards } from '../lib/hub'
import { PanelDialog, type Task } from './PanelDialog'

interface Props {
  /** The one that is changed; nothing for a new one. */
  before: Dashboard | undefined
  /** What it begins as. */
  start: { name: string; about: string; panels: readonly Panel[] }
}

const keys = new WeakMap<Panel, number>()
let last = 0

/** A name for a panel that stays with it when it is moved. */
function keyOf(p: Panel): number {
  const key = keys.get(p) ?? ++last
  keys.set(p, key)
  return key
}

export function DashboardForm({ before, start }: Props) {
  const navigate = useNavigate()
  const client = useQueryClient()
  const [task, setTask] = useState<Task | null>(null)
  const back = () => (before === undefined ? navigate({ to: '/dashboards' }) : navigate({ to: '/dashboards/$id', params: { id: before.id } }))
  const save = useMutation({
    mutationFn: (v: Props['start']) => call(() => dashboards.saveDashboard({ dashboard: dashboardOf(before, v) }, { timeoutMs: 10_000 }), [Status.InvalidArgument]),
    onSuccess: async ({ dashboard }) => {
      notifications.show({ title: before === undefined ? 'The dashboard is added' : 'The dashboard is changed', message: 'Everybody who can sign in sees it.' })
      await afresh(client)
      await navigate({ to: '/dashboards/$id', params: { id: dashboard?.id ?? '' }, ignoreBlocker: true })
    },
  })
  const form = useForm({ defaultValues: start, onSubmit: ({ value }) => save.mutate(value) })
  const list = useRef<HTMLDivElement>(null)
  // What is typed for a panel would be lost as well.
  const isChanged = () => {
    const now = form.state.values
    return task !== null || now.name !== start.name || now.about !== start.about || now.panels !== start.panels
  }
  const leave = useBlocker({ shouldBlockFn: isChanged, enableBeforeUnload: isChanged, withResolver: true })

  return (
    <form
      onSubmit={(e) => {
        e.preventDefault()
        void form.handleSubmit()
      }}
    >
      <Stack gap="md">
        <form.Field name="name" validators={{ onSubmit: ({ value }) => (value.trim() === '' ? 'Give it a name.' : undefined) }}>
          {(field) => <TextInput label="Name" placeholder="Our web servers" autoComplete="off" maxLength={MAX_NAME} value={field.state.value} onChange={(e) => field.handleChange(e.currentTarget.value)} error={field.state.meta.errors[0]} />}
        </form.Field>
        <form.Field name="about">
          {(field) => <Textarea label="What it is for" autosize minRows={2} maxRows={6} maxLength={MAX_ABOUT} value={field.state.value} onChange={(e) => field.handleChange(e.currentTarget.value)} />}
        </form.Field>
        <form.Field name="panels" validators={{ onSubmit: ({ value }) => (value.length === 0 ? 'Add a panel.' : undefined) }}>
          {(field) => {
            const all = field.state.value
            // The button that was pressed is gone then, and the keyboard
            // would start again at the top of the page.
            const remove = (i: number) => {
              field.handleChange(all.filter((_, at) => at !== i))
              list.current?.focus()
            }
            return (
              <Input.Wrapper label="Panels" labelElement="div" error={field.state.meta.errors[0]}>
                <Stack gap="xs" my="xs" role="group" aria-label="Panels" ref={list} tabIndex={-1}>
                  {all.map((p, i) => (
                    <Card key={keyOf(p)} withBorder padding="sm">
                      <Group justify="space-between" wrap="nowrap" align="flex-start">
                        <div>
                          <Text fw={500} style={{ wordBreak: 'break-word' }}>{p.title}</Text>
                          <Text size="sm" c="dimmed" style={{ wordBreak: 'break-word' }}>{words(p)}{p.wide && ' As wide as the page.'}</Text>
                        </div>
                        <Menu position="bottom-end">
                          <Menu.Target>
                            <ActionIcon variant="subtle" color="gray" aria-label={`Actions for ${p.title}`}><IconDotsVertical size={16} aria-hidden /></ActionIcon>
                          </Menu.Target>
                          <Menu.Dropdown>
                            <Menu.Item leftSection={<IconPencil size={16} aria-hidden />} onClick={() => setTask({ at: i, panel: p })}>Change</Menu.Item>
                            <Menu.Item disabled={i === 0} leftSection={<IconArrowUp size={16} aria-hidden />} onClick={() => field.handleChange(moved(all, i, i - 1))}>Move up</Menu.Item>
                            <Menu.Item disabled={i === all.length - 1} leftSection={<IconArrowDown size={16} aria-hidden />} onClick={() => field.handleChange(moved(all, i, i + 1))}>Move down</Menu.Item>
                            <Menu.Item color="red" leftSection={<IconTrash size={16} aria-hidden />} onClick={() => remove(i)}>Remove</Menu.Item>
                          </Menu.Dropdown>
                        </Menu>
                      </Group>
                    </Card>
                  ))}
                  <Group>
                    <Button variant="default" disabled={all.length >= MAX_PANELS} leftSection={<IconPlus size={16} aria-hidden />} onClick={() => setTask({ at: all.length, panel: undefined })}>Add a panel</Button>
                  </Group>
                </Stack>
              </Input.Wrapper>
            )
          }}
        </form.Field>
        {save.isError && <Alert color="red" title="The dashboard is not saved" role="alert">{save.error.message}</Alert>}
        <Group justify="flex-end">
          <Button variant="default" onClick={() => void back()}>Cancel</Button>
          <Button type="submit" loading={save.isPending}>{before === undefined ? 'Add the dashboard' : 'Save'}</Button>
        </Group>
      </Stack>
      <PanelDialog task={task} isCovered={leave.status === 'blocked'} close={() => setTask(null)} done={(at, panel) => {
        if (task?.panel !== undefined) keys.set(panel, keyOf(task.panel))
        form.setFieldValue('panels', (all) => [...all.slice(0, at), panel, ...all.slice(at + 1)])
      }} />
      <Modal opened={leave.status === 'blocked'} onClose={() => leave.reset?.()} title="Leave without saving">
        <Stack gap="md">
          <Text>What you changed on this dashboard is not saved.</Text>
          <Group justify="flex-end">
            <Button variant="default" onClick={() => leave.reset?.()}>Stay here</Button>
            <Button color="red" onClick={() => leave.proceed?.()}>Leave</Button>
          </Group>
        </Stack>
      </Modal>
    </form>
  )
}
