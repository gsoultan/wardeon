// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// Adding an agent, giving one another key, and removing one.

import { Alert, Button, Code, CopyButton, Group, Modal, Stack, Text, TextInput } from '@mantine/core'
import { Code as Status } from '@connectrpc/connect'
import { useForm } from '@tanstack/react-form'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { agentSettings, isLoopback, MAX_NAME, nameProblem } from '../lib/agents'
import { agents, call } from '../lib/hub'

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
  if (add.data) return <Key name={add.variables} value={add.data.key} close={close} />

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
              description="The host's name, or the name a Gateon gateway sends its events under. Its events carry this name."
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

function Key({ name, value, close }: { name: string; value: string; close: () => void }) {
  const origin = window.location.origin
  const settings = agentSettings(origin, name, value)

  return (
    <Stack gap="md">
      <Text>Put these lines in <Code>/etc/wardeon/agent.env</Code> on <Text span fw={600}>{name}</Text>, then run <Code>sudo systemctl restart wardeon-agent</Code> there. For Gateon, use the same address, name and key.</Text>
      <Code block style={{ whiteSpace: 'pre-wrap', wordBreak: 'break-all' }}>{settings}</Code>
      {isLoopback(origin) && (
        <Alert color="yellow" title="Only this computer reaches that address">On any other host, put the address at which it reaches the hub.</Alert>
      )}
      <Alert color="gray" title="The key is not shown again">The hub keeps only a hash of it. If it is lost, give the agent another one.</Alert>
      <Group justify="flex-end">
        <CopyButton value={settings}>
          {({ copied, copy }) => <Button variant="default" onClick={copy}>{copied ? 'Copied' : 'Copy the lines'}</Button>}
        </CopyButton>
        <Button onClick={close}>I have the key</Button>
      </Group>
    </Stack>
  )
}
