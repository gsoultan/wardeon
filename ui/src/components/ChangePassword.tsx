// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { Alert, Button, Group, PasswordInput, Stack, Text } from '@mantine/core'
import { notifications } from '@mantine/notifications'
import { Code as Status } from '@connectrpc/connect'
import { useForm } from '@tanstack/react-form'
import { useMutation } from '@tanstack/react-query'
import { access, call } from '../lib/hub'

/** The hub's own limits. */
const MIN = 15
const MAX = 256

export default function ChangePassword({ account, done }: { account: string; done: () => void }) {
  const change = useMutation({
    mutationFn: (p: { password: string; newPassword: string }) =>
      call(() => access.changePassword(p, { timeoutMs: 15_000 }), [Status.InvalidArgument, Status.ResourceExhausted]),
    onSuccess: () => {
      notifications.show({ title: 'Your password is changed', message: 'Your other sessions have ended.' })
      done()
    },
  })
  const form = useForm({
    defaultValues: { old: '', next: '', again: '' },
    onSubmit: ({ value }) => change.mutate({ password: value.old, newPassword: value.next }),
  })

  return (
    <form
      onSubmit={(e) => {
        e.preventDefault()
        void form.handleSubmit()
      }}
    >
      <Stack gap="md">
        {/* Tells a password manager which account this is about. */}
        <input type="text" name="username" autoComplete="username" value={account} readOnly hidden />
        <form.Field name="old" validators={{ onSubmit: ({ value }) => (value === '' ? 'Type the password you have now.' : undefined) }}>
          {(field) => (
            <PasswordInput
              label="Current password"
              autoComplete="current-password"
              data-autofocus
              maxLength={MAX}
              value={field.state.value}
              onChange={(e) => field.handleChange(e.currentTarget.value)}
              error={field.state.meta.errors[0]}
            />
          )}
        </form.Field>
        <form.Field name="next" validators={{ onSubmit: ({ value }) => ([...value].length < MIN ? `Use at least ${MIN} characters, such as a few words.` : undefined) }}>
          {(field) => (
            <PasswordInput
              label="New password"
              description={`At least ${MIN} characters. A few words are easier to remember than symbols.`}
              autoComplete="new-password"
              maxLength={MAX}
              value={field.state.value}
              onChange={(e) => field.handleChange(e.currentTarget.value)}
              error={field.state.meta.errors[0]}
            />
          )}
        </form.Field>
        <form.Field
          name="again"
          validators={{ onSubmit: ({ value, fieldApi }) => (value === fieldApi.form.getFieldValue('next') ? undefined : 'This is not the same as the new password.') }}
        >
          {(field) => (
            <PasswordInput
              label="New password again"
              autoComplete="new-password"
              maxLength={MAX}
              value={field.state.value}
              onChange={(e) => field.handleChange(e.currentTarget.value)}
              error={field.state.meta.errors[0]}
            />
          )}
        </form.Field>
        {change.isError && <Alert color="red" title="The password is not changed" role="alert">{change.error.message}</Alert>}
        <Text size="sm" c="dimmed">You stay signed in here and are signed out everywhere else.</Text>
        <Group justify="flex-end">
          <Button variant="default" onClick={done}>Cancel</Button>
          <Button type="submit" loading={change.isPending}>Change password</Button>
        </Group>
      </Stack>
    </form>
  )
}
