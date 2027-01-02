// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// Saying which alerts belong together, where the hub guessed wrong.

import { Alert, Button, Group, Loader, Modal, Select, Stack } from '@mantine/core'
import { notifications } from '@mantine/notifications'
import { Code as Status } from '@connectrpc/connect'
import { useForm } from '@tanstack/react-form'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import type { Alert as Found, Incident } from '../gen/wardeon/v1/detection_pb'
import { count } from '../lib/format'
import { call, detection } from '../lib/hub'
import { called } from '../lib/incidents'
import { shown } from '../lib/work'
import { Which } from './WorkDialog'

/** The alerts to move, and the incident they are in if that is known. */
export interface Move {
  alerts: readonly Found[]
  from?: bigint
}

const NEW = 'new'
const NONE = 'none'
/** As many as the hub lists at once. */
const MAX_CHOICES = 200

interface Props {
  move: Move | null
  close: () => void
  /** The incident the alerts are in now, if they are in one. */
  done: (to: Incident | undefined) => void
}

export function MoveDialog({ move, close, done }: Props) {
  return (
    <Modal opened={move !== null} onClose={close} title={move && `Move ${move.alerts.length === 1 ? 'an alert' : count(move.alerts.length, 'alert')}`}>
      {move && <Form move={move} close={close} done={done} />}
    </Modal>
  )
}

function Form({ move: { alerts, from }, close, done }: Props & { move: Move }) {
  const client = useQueryClient()
  const ids = alerts.map((a) => a.id)
  const isOne = ids.length === 1
  const incidents = useQuery({
    queryKey: ['detection', 'incidents', 'choices'],
    queryFn: ({ signal }) => call(() => detection.listIncidents({ limit: MAX_CHOICES, statuses: shown('todo', '').statuses }, { signal, timeoutMs: 10_000 })),
  })
  const others = incidents.data?.incidents.filter((i) => i.id !== from) ?? []
  const choices = !incidents.isSuccess ? [] : [
    { value: NEW, label: 'A new incident' },
    ...others.map((i) => ({ value: String(i.id), label: called(i) })),
    { value: NONE, label: isOne ? 'None, leave it by itself' : 'None, leave each by itself' },
  ]
  const move = useMutation({
    mutationFn: (to: string) => call(() => detection.moveAlerts({ ids, none: to === NONE, incident: to === NONE || to === NEW ? 0n : BigInt(to) }, { timeoutMs: 10_000 }), [Status.FailedPrecondition, Status.InvalidArgument, Status.NotFound]),
    onSuccess: ({ incident }) => {
      const title = isOne ? 'The alert is moved' : `${count(ids.length, 'alert')} are moved`
      const where = isOne ? 'It is' : 'They are'
      notifications.show({ title, message: incident ? `${where} part of ${incident.title} now.` : `${where} in no incident now.` })
      done(incident)
      return client.invalidateQueries({ queryKey: ['detection'] })
    },
  })
  const form = useForm({
    defaultValues: { to: '' },
    onSubmit: ({ value: { to } }) => move.mutate(to),
  })

  return (
    <form
      onSubmit={(e) => {
        e.preventDefault()
        void form.handleSubmit()
      }}
    >
      <Stack gap="md">
        <Which alerts={alerts} />
        {incidents.isError ? (
          <>
            <Alert color="red" title="Incidents could not be loaded" role="alert">{incidents.error.message}</Alert>
            <Button variant="default" loading={incidents.isFetching} onClick={() => void incidents.refetch()}>Try again</Button>
          </>
        ) : (
          <form.Field name="to" validators={{ onSubmit: ({ value }) => (value === '' ? `Choose where ${isOne ? 'it goes' : 'they go'}.` : undefined) }}>
            {(field) => (
              <Select
                label="Where to"
                description={`The hub does not move ${isOne ? 'it' : 'them'} again.`}
                placeholder="Choose an incident"
                nothingFoundMessage={incidents.isPending ? 'Loading incidents…' : 'No such incident'}
                rightSection={incidents.isPending && <Loader size="xs" aria-label="Loading incidents" />}
                data={choices}
                allowDeselect={false}
                searchable={choices.length > 10}
                data-autofocus
                value={field.state.value === '' ? null : field.state.value}
                onChange={(v) => field.handleChange(v ?? '')}
                error={field.state.meta.errors[0]}
              />
            )}
          </form.Field>
        )}
        {move.isError && <Alert color="red" title="Nothing is moved" role="alert">{move.error.message}</Alert>}
        <Group justify="flex-end">
          <Button variant="default" onClick={close}>Cancel</Button>
          <Button type="submit" disabled={!incidents.isSuccess} loading={move.isPending}>Move</Button>
        </Group>
      </Stack>
    </form>
  )
}
