// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// Adding an agent, giving one another key, and removing one.

import { Alert, Anchor, Button, Code, CopyButton, Group, Loader, Modal, SegmentedControl, Stack, Text, TextInput } from '@mantine/core'
import { Code as Status } from '@connectrpc/connect'
import { useForm } from '@tanstack/react-form'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { agentSettings, isLoopback, MAX_NAME, nameProblem, programLine, RELEASES, windowsInstall } from '../lib/agents'
import { agents, call, hub } from '../lib/hub'

/** What the Agents page is asked to do, and to which agent. */
export type Task = { do: 'add' } | { do: 'replace' | 'remove'; name: string }

const TITLE = { add: 'Add an agent', replace: 'Give an agent another key', remove: 'Remove an agent' }

export function AgentDialog({ task, close }: { task: Task | null; close: () => void }) {
  return (
    // A key is shown once, so a stray click must not take it away.
    <Modal opened={task !== null} onClose={close} title={task && TITLE[task.do]} size="lg" closeOnClickOutside={false} closeOnEscape={false}>
      {task?.do === 'add' && <Add close={close} />}
      {task?.do === 'replace' && <Replace name={task.name} close={close} />}
      {task?.do === 'remove' && <Remove name={task.name} close={close} />}
    </Modal>
  )
}

/** Runs a change and has the list of agents asked for again. */
function useChange<T, R>(run: (input: T) => Promise<R>, onSuccess?: () => void) {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (input: T) => call(() => run(input), [Status.InvalidArgument]),
    onSuccess: () => {
      onSuccess?.()
      return client.invalidateQueries({ queryKey: ['access', 'agents'] })
    },
  })
}

function Add({ close }: { close: () => void }) {
  const add = useChange((name: string) => agents.addAgent({ name }, { timeoutMs: 10_000 }))
  const form = useForm({ defaultValues: { name: '' }, onSubmit: ({ value }) => add.mutate(value.name.trim()) })
  if (add.data) return <Key name={add.variables} value={add.data.key} isNew close={close} />

  return (
    <form
      onSubmit={(e) => {
        e.preventDefault()
        void form.handleSubmit()
      }}
    >
      <Stack gap="md">
        <form.Field name="name" validators={{ onSubmit: ({ value }) => nameProblem(value.trim()) }}>
          {(field) => (
            <TextInput
              label="Name"
              description="The name of the host or program, or the one a Gateon gateway sends its events under. Its events carry this name."
              placeholder="web-01"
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
        {add.isError && <Alert color="red" title="The agent is not added" role="alert">{add.error.message}</Alert>}
        <Group justify="flex-end">
          <Button variant="default" onClick={close}>Cancel</Button>
          <Button type="submit" loading={add.isPending}>Add agent</Button>
        </Group>
      </Stack>
    </form>
  )
}

function Replace({ name, close }: { name: string; close: () => void }) {
  const replace = useChange(() => agents.replaceAgentKey({ name }, { timeoutMs: 10_000 }))
  if (replace.data) return <Key name={name} value={replace.data.key} close={close} />

  return (
    <Stack gap="md">
      <Text>The key that <Text span fw={600}>{name}</Text> has now stops working at once. It keeps its events and sends them once it has the new key.</Text>
      {replace.isError && <Alert color="red" title="The key is not replaced" role="alert">{replace.error.message}</Alert>}
      <Group justify="flex-end">
        <Button variant="default" onClick={close}>Cancel</Button>
        <Button color="red" loading={replace.isPending} onClick={() => replace.mutate(undefined)}>Replace the key of {name}</Button>
      </Group>
    </Stack>
  )
}

function Remove({ name, close }: { name: string; close: () => void }) {
  const remove = useChange(() => agents.removeAgent({ name }, { timeoutMs: 10_000 }), close)

  return (
    <Stack gap="md">
      <Text>The key of <Text span fw={600}>{name}</Text> stops working at once, and Wardeon no longer watches that host. The events it sent stay.</Text>
      {remove.isError && <Alert color="red" title="The agent is not removed" role="alert">{remove.error.message}</Alert>}
      <Group justify="flex-end">
        <Button variant="default" onClick={close}>Cancel</Button>
        <Button color="red" loading={remove.isPending} onClick={() => remove.mutate(undefined)}>Remove {name}</Button>
      </Group>
    </Stack>
  )
}

/** What the host of an agent runs, or a program that sends by itself. */
type System = 'linux' | 'windows' | 'program'

const SYSTEMS: { value: System; label: string }[] = [
  { value: 'linux', label: 'Linux' },
  { value: 'windows', label: 'Windows' },
  { value: 'program', label: 'Program' },
]

/** How to have Windows write down more than it does by itself. */
const WINDOWS_LOGS = 'https://github.com/gsoultan/wardeon#windows'

/** How what is not ours sends its events. */
const PROGRAMS = 'https://github.com/gsoultan/wardeon#containers-functions-and-your-own-programs'

/** Where its settings are, and what has it read them again. */
const SETTINGS = {
  linux: { file: '/etc/wardeon/agent.env', restart: 'sudo systemctl restart wardeon-agent' },
  windows: { file: 'C:\\ProgramData\\Wardeon\\agent.env', restart: 'Restart-Service wardeon-agent' },
}

function Key({ name, value, isNew = false, close }: { name: string; value: string; isNew?: boolean; close: () => void }) {
  const [system, setSystem] = useState<System>('linux')
  const status = useQuery({
    queryKey: ['hub', 'status'],
    queryFn: ({ signal }) => call(() => hub.getStatus({}, { signal, timeoutMs: 5_000 })),
    enabled: isNew,
  })
  const origin = window.location.origin
  const installs = isNew && system === 'windows'
  const waits = installs && status.isPending
  const lines = installs ? windowsInstall(status.data?.version ?? 'VERSION', origin, name, value) : system === 'program' ? programLine(origin, value) : agentSettings(origin, name, value)

  return (
    <Stack gap="md">
      <SegmentedControl aria-label="What sends the events" fullWidth value={system} onChange={(v) => setSystem(v as System)} data={SYSTEMS} />
      {installs ? (
        <Text>Run this line on <Text span fw={600}>{name}</Text> as an administrator. It downloads the installer from <Anchor href={RELEASES} target="_blank" rel="noreferrer">Wardeon's releases</Anchor>; on a host without internet, put the path of a copy in place of the installer's address. Then have Windows <Anchor href={WINDOWS_LOGS} target="_blank" rel="noreferrer">write down which programs are started</Anchor>, which many rules look at.</Text>
      ) : system === 'program' ? (
        <Text>This line sends one event as <Text span fw={600}>{name}</Text>, to try it. Have the program send its own to the same address, as JSON and with the same header. See <Anchor href={PROGRAMS} target="_blank" rel="noreferrer">how to set up Docker, Fluent Bit, and programs made for Splunk or Graylog</Anchor>.</Text>
      ) : (
        <Text>Put these lines in <Code>{SETTINGS[system].file}</Code> on <Text span fw={600}>{name}</Text>, then run <Code>{SETTINGS[system].restart}</Code> there{system === 'windows' && ', in PowerShell as an administrator'}. For Gateon, use the same address, name and key.</Text>
      )}
      {waits ? (
        <Group gap="xs" role="status"><Loader size="xs" /><Text>Asking the hub for its version…</Text></Group>
      ) : (
        <Code block style={{ whiteSpace: 'pre-wrap', wordBreak: 'break-all' }}>{lines}</Code>
      )}
      {installs && status.isError && !status.data && (
        <>
          <Alert color="red" title="The hub did not say its version" role="alert">{status.error.message} Try again, or replace VERSION with it in the line, both times.</Alert>
          <Button variant="default" loading={status.isFetching} onClick={() => void status.refetch()}>Try again</Button>
        </>
      )}
      {isLoopback(origin) && (
        <Alert color="yellow" title="Only this computer reaches that address">On any other host, put the address at which it reaches the hub.</Alert>
      )}
      <Alert color="gray" title="The key is not shown again">The hub keeps only a hash of it. If it is lost, replace it on the Agents page.</Alert>
      <Group justify="flex-end">
        <CopyButton value={lines}>
          {({ copied, copy }) => <Button variant="default" disabled={waits} onClick={copy}>{copied ? 'Copied' : installs || system === 'program' ? 'Copy the line' : 'Copy the lines'}</Button>}
        </CopyButton>
        <Button onClick={close}>I have the key</Button>
      </Group>
    </Stack>
  )
}
