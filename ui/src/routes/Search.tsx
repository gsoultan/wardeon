// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { Alert, Button, Code, Group, List, Loader, Stack, Text, TextInput, Title } from '@mantine/core'
import { Code as Status } from '@connectrpc/connect'
import { IconBookmark } from '@tabler/icons-react'
import { useForm } from '@tanstack/react-form'
import { useInfiniteQuery, useQuery } from '@tanstack/react-query'
import { useNavigate, useSearch } from '@tanstack/react-router'
import { useState } from 'react'
import { EventTable } from '../components/EventTable'
import { KeptSearches, SearchDialog, searchesQuery, type Task } from '../components/KeptSearches'
import { MAX_SEARCHES } from '../lib/dashboards'
import { since } from '../lib/format'
import { call, hub } from '../lib/hub'
import { mayWork } from '../lib/work'
import { sessionQuery } from '../queryClient'
import { useUi } from '../store/ui'

/** The longest query the console sends; the hub enforces its own limit too. */
const MAX_QUERY = 2000
const LIMIT = 100
/** At most this many pages are held and drawn. */
const MAX_PAGES = 20

const EXAMPLES: [query: string, finds: string][] = [
  ['"Failed password"', 'text in the message, capitals as written'],
  ['source.ip = 203.0.113.7', 'a field with this value'],
  ['level >= high and not source = nginx', 'levels: info, low, medium, high, critical'],
  ['http.response.status_code >= 500', 'numbers, compared as numbers'],
  ['user.name in (root, admin) or exists(process.name)', 'any of these'],
]

export default function Search() {
  const { q } = useSearch({ from: '/search' })
  // The query is in the address, so a search can be shared and gone back to.
  return <SearchFor key={q ?? ''} q={q ?? ''} />
}

function SearchFor({ q }: { q: string }) {
  const navigate = useNavigate()
  const range = useUi((s) => s.timeRange)
  const form = useForm({
    defaultValues: { query: q },
    onSubmit: ({ value }) => {
      const next = value.query.trim()
      if (next === q) void found.refetch()
      else void navigate({ to: '/search', search: { q: next } })
    },
  })
  const found = useInfiniteQuery({
    queryKey: ['hub', 'search', q, range],
    enabled: q !== '',
    queryFn: ({ signal, pageParam }) => call(() => hub.searchEvents({
      query: q,
      limit: LIMIT,
      beforeUnixNanos: pageParam,
      afterUnixNanos: since(range),
    }, { signal, timeoutMs: 15_000 }), [Status.InvalidArgument]),
    initialPageParam: 0n,
    getNextPageParam: (last, pages) =>
      last.nextBeforeUnixNanos === 0n || pages.length >= MAX_PAGES ? undefined : last.nextBeforeUnixNanos,
    // A search that makes no sense makes none the second time either.
    retry: false,
  })

  const events = found.data?.pages.flatMap((p) => p.events) ?? []
  const last = found.data?.pages.at(-1)

  return (
    <Stack gap="lg">
      <Title order={1}>Search</Title>
      <form
        role="search"
        onSubmit={(e) => {
          e.preventDefault()
          void form.handleSubmit()
        }}
      >
        <form.Field
          name="query"
          validators={{
            onChange: ({ value }) =>
              value.trim() === '' ? 'Type a query, for example level >= high.' :
              value.length > MAX_QUERY ? `Keep the query under ${MAX_QUERY} characters.` : undefined,
          }}
        >
          {(field) => (
            <Group align="flex-start" wrap="nowrap">
              <TextInput
                label="Query"
                placeholder="source.ip = 203.0.113.7 and level >= medium"
                ff="monospace"
                style={{ flex: 1 }}
                value={field.state.value}
                onChange={(e) => field.handleChange(e.currentTarget.value)}
                onBlur={field.handleBlur}
                error={field.state.meta.isTouched ? field.state.meta.errors[0] : undefined}
              />
              <Button type="submit" mt={25} loading={found.isFetching && !found.isFetchingNextPage}>Run</Button>
            </Group>
          )}
        </form.Field>
      </form>
      {q === '' ? (
        <>
          <Alert color="gray" title="What you can search for">
            <List size="sm" spacing={4}>
              {EXAMPLES.map(([query, finds]) => <List.Item key={query}><Code>{query}</Code> {finds}</List.Item>)}
            </List>
          </Alert>
          <KeptSearches />
        </>
      ) : found.isPending ? (
        <Group gap="xs"><Loader size="xs" /><Text>Searching…</Text></Group>
      ) : found.isError ? (
        <Alert color="red" title="The search did not run">{found.error.message}</Alert>
      ) : (
        <>
          <Keep q={q} />
          {found.data.pages.some((p) => p.damagedBlocks > 0n) && (
            <Alert color="red" title="Some stored events could not be read">Part of the hub's disk is damaged, so events may be missing here. The hub's log says which files.</Alert>
          )}
          {events.length === 0 && !last?.outOfTime ? (
            <Alert color="gray" title="No events match">Try a longer time range, or fewer conditions.</Alert>
          ) : (
            <EventTable events={events} />
          )}
          {found.hasNextPage ? (
            <Group>
              <Button variant="default" loading={found.isFetchingNextPage} onClick={() => void found.fetchNextPage()}>
                {last?.outOfTime ? 'Keep searching further back' : 'Show older events'}
              </Button>
              {last?.outOfTime && <Text size="sm" c="dimmed">The hub stopped after a few seconds, before it had looked through the whole time range.</Text>}
            </Group>
          ) : last !== undefined && last.nextBeforeUnixNanos !== 0n && (
            <Text size="sm" c="dimmed">There are more. Add conditions to see them.</Text>
          )}
        </>
      )}
    </Stack>
  )
}

/** Offers to keep the search that ran, or says what it is kept as. */
function Keep({ q }: { q: string }) {
  const [task, setTask] = useState<Task | null>(null)
  const mayKeep = mayWork(useQuery(sessionQuery).data?.session?.role)
  const list = useQuery(searchesQuery)
  const all = list.data?.searches
  const kept = all?.find((s) => s.search === q)
  if (list.isError) return <Alert color="red" title="Kept searches could not be loaded">{list.error.message}</Alert>
  if (all === undefined) return null
  if (kept !== undefined) return <Text size="sm" c="dimmed" style={{ wordBreak: 'break-word' }}>Kept as {kept.name}.</Text>
  if (!mayKeep) return null

  return (
    <Group>
      <Button variant="default" disabled={all.length >= MAX_SEARCHES} leftSection={<IconBookmark size={16} aria-hidden />} onClick={() => setTask({ do: 'keep', search: q })}>Keep</Button>
      <SearchDialog task={task} close={() => setTask(null)} />
    </Group>
  )
}
