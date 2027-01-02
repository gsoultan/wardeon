// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// The searches people kept, for everybody: keeping one, changing it, and
// removing it.

import { ActionIcon, Alert, Button, Group, Loader, Menu, Modal, Stack, Table, Text, TextInput, Title } from '@mantine/core'
import { notifications } from '@mantine/notifications'
import { Code as Status } from '@connectrpc/connect'
import { IconDotsVertical, IconPencil, IconTrash } from '@tabler/icons-react'
import { useForm } from '@tanstack/react-form'
import { queryOptions, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import type { SavedSearch } from '../gen/wardeon/v1/dashboard_pb'
import { MAX_NAME, MAX_SEARCH, SEARCHES } from '../lib/dashboards'
import { ago, count, time } from '../lib/format'
import { call, dashboards } from '../lib/hub'
import { mayWork } from '../lib/work'
import { sessionQuery } from '../queryClient'
import { TextLink } from './TextLink'

/** What is asked for: to keep a search, or to change or remove one that is kept. */
export type Task = { do: 'keep'; search: string } | { do: 'change' | 'remove'; kept: SavedSearch }

const TITLE = { keep: 'Keep a search', change: 'Change a search', remove: 'Remove a search' }

export const searchesQuery = queryOptions({
  queryKey: SEARCHES,
  queryFn: ({ signal }) => call(() => dashboards.listSearches({}, { signal, timeoutMs: 10_000 })),
  staleTime: 60_000,
})

export function SearchDialog({ task, close }: { task: Task | null; close: () => void }) {
  return (
    <Modal opened={task !== null} onClose={close} title={task && TITLE[task.do]} size="lg">
      {task?.do === 'keep' && <Edit before={undefined} search={task.search} close={close} />}
      {task?.do === 'change' && <Edit before={task.kept} search={task.kept.search} close={close} />}
      {task?.do === 'remove' && <Remove kept={task.kept} close={close} />}
    </Modal>
  )
}

/** Runs a change and has the list asked for again. */
function useChange<T, R>(run: (input: T) => Promise<R>, onSuccess: () => void) {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (input: T) => call(() => run(input), [Status.InvalidArgument]),
    onSuccess: () => {
      onSuccess()
      return client.invalidateQueries({ queryKey: SEARCHES })
    },
  })
}

function Edit({ before, search, close }: { before: SavedSearch | undefined; search: string; close: () => void }) {
  const save = useChange(
    (v: { name: string; search: string }) => dashboards.saveSearch({ search: { id: before?.id ?? 0n, name: v.name.trim(), search: v.search.trim(), changedUnixNanos: before?.changedUnixNanos ?? 0n } }, { timeoutMs: 10_000 }),
    () => {
      notifications.show({ title: before ? 'The search is changed' : 'The search is kept', message: 'Everybody finds it on the Search page.' })
      close()
    },
  )
  const form = useForm({ defaultValues: { name: before?.name ?? '', search }, onSubmit: ({ value }) => save.mutate(value) })

  return (
    <form
      onSubmit={(e) => {
        e.preventDefault()
        void form.handleSubmit()
      }}
    >
      <Stack gap="md">
        <form.Field name="name" validators={{ onSubmit: ({ value }) => (value.trim() === '' ? 'Give it a name.' : undefined) }}>
          {(field) => <TextInput label="Name" placeholder="Failed sign-ins of root" autoComplete="off" data-autofocus maxLength={MAX_NAME} value={field.state.value} onChange={(e) => field.handleChange(e.currentTarget.value)} error={field.state.meta.errors[0]} />}
        </form.Field>
        <form.Field name="search" validators={{ onSubmit: ({ value }) => (value.trim() === '' ? 'Type a query, for example level >= high.' : undefined) }}>
          {(field) => <TextInput label="Query" styles={{ input: { fontFamily: 'var(--mantine-font-family-monospace)' } }} autoComplete="off" spellCheck={false} maxLength={MAX_SEARCH} value={field.state.value} onChange={(e) => field.handleChange(e.currentTarget.value)} error={field.state.meta.errors[0]} />}
        </form.Field>
        {save.isError && <Alert color="red" title={before ? 'The search is not saved' : 'The search is not kept'} role="alert">{save.error.message}</Alert>}
        <Group justify="flex-end">
          <Button variant="default" onClick={close}>Cancel</Button>
          <Button type="submit" loading={save.isPending}>{before ? 'Save' : 'Keep the search'}</Button>
        </Group>
      </Stack>
    </form>
  )
}

function Remove({ kept: s, close }: { kept: SavedSearch; close: () => void }) {
  const remove = useChange(
    () => dashboards.removeSearch({ id: s.id }, { timeoutMs: 10_000 }),
    () => {
      notifications.show({ title: 'The search is removed', message: 'The events it finds stay.' })
      close()
    },
  )

  return (
    <Stack gap="md">
      <div>
        <Text fw={600} style={{ wordBreak: 'break-word' }}>{s.name}</Text>
        <Text size="sm" ff="monospace" style={{ wordBreak: 'break-word' }}>{s.search}</Text>
      </div>
      <Text>It is gone for everybody. The events it finds stay.</Text>
      {remove.isError && <Alert color="red" title="The search is not removed" role="alert">{remove.error.message}</Alert>}
      <Group justify="flex-end">
        <Button variant="default" onClick={close}>Cancel</Button>
        <Button color="red" loading={remove.isPending} onClick={() => remove.mutate(undefined)}>Remove the search</Button>
      </Group>
    </Stack>
  )
}

/** The searches that are kept, each leading to what it finds. */
export function KeptSearches() {
  const [task, setTask] = useState<Task | null>(null)
  const mayChange = mayWork(useQuery(sessionQuery).data?.session?.role)
  const list = useQuery(searchesQuery)
  const rows = list.data?.searches ?? []
  const unreadable = list.data?.unreadable ?? 0

  return (
    <Stack gap="xs">
      <Title order={2} size="h4">Kept searches</Title>
      {unreadable > 0 && <Alert color="yellow" title={`${count(unreadable, 'search', 'searches')} cannot be used`}>This version of Wardeon cannot read them. They are kept for a newer one.</Alert>}
      {list.isPending ? (
        <Group gap="xs"><Loader size="xs" /><Text>Loading searches…</Text></Group>
      ) : list.isError ? (
        <Alert color="red" title="Kept searches could not be loaded">{list.error.message}</Alert>
      ) : rows.length === 0 ? (
        <Alert color="gray" title="No searches are kept">{mayChange ? 'Run one and choose Keep, and everybody finds it here.' : 'An analyst or an administrator can keep one for everybody.'}</Alert>
      ) : (
        <Table.ScrollContainer minWidth={560}>
          <Table highlightOnHover>
            <Table.Thead>
              <Table.Tr>
                <Table.Th w="70%">Search</Table.Th>
                <Table.Th>From</Table.Th>
                {mayChange && <Table.Th w={40} aria-label="Actions" />}
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {rows.map((s) => (
                <Table.Tr key={String(s.id)}>
                  <Table.Td>
                    <TextLink to="/search" search={{ q: s.search }} fw={500} style={{ wordBreak: 'break-word' }}>{s.name}</TextLink>
                    <Text size="sm" ff="monospace" c="dimmed" style={{ wordBreak: 'break-word' }}>{s.search}</Text>
                  </Table.Td>
                  <Table.Td><Text size="sm" title={time(s.changedUnixNanos)}>{s.changedBy}, {ago(s.changedUnixNanos)}</Text></Table.Td>
                  {mayChange && (
                    <Table.Td>
                      <Menu position="bottom-end">
                        <Menu.Target>
                          <ActionIcon variant="subtle" color="gray" aria-label={`Actions for ${s.name}`}><IconDotsVertical size={16} aria-hidden /></ActionIcon>
                        </Menu.Target>
                        <Menu.Dropdown>
                          <Menu.Item leftSection={<IconPencil size={16} aria-hidden />} onClick={() => setTask({ do: 'change', kept: s })}>Change</Menu.Item>
                          <Menu.Item color="red" leftSection={<IconTrash size={16} aria-hidden />} onClick={() => setTask({ do: 'remove', kept: s })}>Remove</Menu.Item>
                        </Menu.Dropdown>
                      </Menu>
                    </Table.Td>
                  )}
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        </Table.ScrollContainer>
      )}
      <SearchDialog task={task} close={() => setTask(null)} />
    </Stack>
  )
}
