// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// Taking another second factor, as for a new phone, and new recovery codes.
// Both ask for the password and a code again: a browser that was left open is
// not enough to change how somebody signs in.

import { Alert, Button, Group, PasswordInput, Stack, Text } from '@mantine/core'
import { notifications } from '@mantine/notifications'
import { Code as Status } from '@connectrpc/connect'
import { useForm } from '@tanstack/react-form'
import { useMutation } from '@tanstack/react-query'
import { codeProblem, eitherProblem } from '../lib/factor'
import { access, call } from '../lib/hub'
import { sessionChanged } from '../queryClient'
import { CodeInput, FactorKey, RecoveryCodes, useNewFactor } from './SecondFactor'

/** The hub's own limit. */
const MAX_PASSWORD = 256
const WORDED = [Status.InvalidArgument, Status.ResourceExhausted]

export default function ChangeFactor({ account, codesOnly, done }: { account: string; codesOnly: boolean; done: () => void }) {
  return codesOnly ? <NewCodes account={account} done={done} /> : <NewFactor account={account} done={done} />
}

function NewFactor({ account, done }: { account: string; done: () => void }) {
  const factor = useNewFactor()
  const set = useMutation({
    mutationFn: (p: { password: string; currentCode: string; code: string }) =>
      call(() => access.setSecondFactor({ secret: factor.data?.secret ?? '', ...p }, { timeoutMs: 15_000 }), WORDED),
    onSuccess: ({ session }) => {
      sessionChanged(session)
      notifications.show({ title: 'Your second factor is changed', message: 'Your other sessions have ended.' })
    },
  })
  const form = useForm({
    defaultValues: { password: '', currentCode: '', code: '' },
    onSubmit: ({ value }) => set.mutate(value),
  })
  if (set.data) return <RecoveryCodes account={account} codes={set.data.recoveryCodes} done={done} />

  return (
    <form
      onSubmit={(e) => {
        e.preventDefault()
        void form.handleSubmit()
      }}
    >
      <Stack gap="md">
        <input type="text" name="username" autoComplete="username" value={account} readOnly hidden />
        <form.Field name="password" validators={{ onSubmit: ({ value }) => (value === '' ? 'Type your password.' : undefined) }}>
          {(field) => <Password value={field.state.value} onChange={field.handleChange} error={field.state.meta.errors[0]} />}
        </form.Field>
        <form.Field name="currentCode" validators={{ onSubmit: ({ value }) => eitherProblem(value) }}>
          {(field) => (
            <CodeInput
              label="Code you have now"
              description="The 6 digits your app shows, or a recovery code if the phone is gone."
              recovery
              value={field.state.value}
              onChange={field.handleChange}
              error={field.state.meta.errors[0]}
            />
          )}
        </form.Field>
        <FactorKey factor={factor} />
        <form.Field name="code" validators={{ onSubmit: ({ value }) => codeProblem(value) }}>
          {(field) => (
            <CodeInput
              label="New code"
              description="The 6 digits the app shows for the new key."
              value={field.state.value}
              onChange={field.handleChange}
              error={field.state.meta.errors[0]}
            />
          )}
        </form.Field>
        {set.isError && <Alert color="red" title="The second factor is not changed" role="alert">{set.error.message}</Alert>}
        <Text size="sm" c="dimmed">The old one and its recovery codes stop working. You stay signed in here and are signed out everywhere else.</Text>
        <Group justify="flex-end">
          <Button variant="default" onClick={done}>Cancel</Button>
          <Button type="submit" loading={set.isPending} disabled={!factor.data}>Change second factor</Button>
        </Group>
      </Stack>
    </form>
  )
}

function NewCodes({ account, done }: { account: string; done: () => void }) {
  const make = useMutation({
    mutationFn: (p: { password: string; code: string }) => call(() => access.newRecoveryCodes(p, { timeoutMs: 15_000 }), WORDED),
    onSuccess: ({ recoveryCodes }) => sessionChanged({ recoveryCodes: recoveryCodes.length }),
  })
  const form = useForm({ defaultValues: { password: '', code: '' }, onSubmit: ({ value }) => make.mutate(value) })
  if (make.data) return <RecoveryCodes account={account} codes={make.data.recoveryCodes} done={done} />

  return (
    <form
      onSubmit={(e) => {
        e.preventDefault()
        void form.handleSubmit()
      }}
    >
      <Stack gap="md">
        <input type="text" name="username" autoComplete="username" value={account} readOnly hidden />
        <Text>You get ten new codes for signing in without your phone. Those you have now stop working.</Text>
        <form.Field name="password" validators={{ onSubmit: ({ value }) => (value === '' ? 'Type your password.' : undefined) }}>
          {(field) => <Password value={field.state.value} onChange={field.handleChange} error={field.state.meta.errors[0]} />}
        </form.Field>
        <form.Field name="code" validators={{ onSubmit: ({ value }) => eitherProblem(value) }}>
          {(field) => (
            <CodeInput
              label="Code"
              description="The 6 digits your app shows, or a recovery code."
              recovery
              value={field.state.value}
              onChange={field.handleChange}
              error={field.state.meta.errors[0]}
            />
          )}
        </form.Field>
        {make.isError && <Alert color="red" title="There are no new codes" role="alert">{make.error.message}</Alert>}
        <Group justify="flex-end">
          <Button variant="default" onClick={done}>Cancel</Button>
          <Button type="submit" loading={make.isPending}>Make new codes</Button>
        </Group>
      </Stack>
    </form>
  )
}

function Password({ value, onChange, error }: { value: string; onChange: (value: string) => void; error: string | undefined }) {
  return (
    <PasswordInput
      label="Password"
      autoComplete="current-password"
      data-autofocus
      maxLength={MAX_PASSWORD}
      value={value}
      onChange={(e) => onChange(e.currentTarget.value)}
      error={error}
    />
  )
}
