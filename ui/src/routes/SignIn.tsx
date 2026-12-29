// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// The page in place of all others while nobody is signed in.

import { Alert, Button, Card, Center, Code, Group, PasswordInput, Stack, Text, TextInput, Title } from '@mantine/core'
import { Code as Status } from '@connectrpc/connect'
import { IconShieldHalf } from '@tabler/icons-react'
import { useForm } from '@tanstack/react-form'
import { useMutation } from '@tanstack/react-query'
import { MAX_NAME } from '../lib/agents'
import { access, call } from '../lib/hub'
import { queryClient, sessionQuery } from '../queryClient'

/** The hub's own limit. */
const MAX_PASSWORD = 256

export default function SignIn({ noAccounts }: { noAccounts: boolean }) {
  const signIn = useMutation({
    mutationFn: (who: { account: string; password: string }) =>
      call(() => access.signIn(who, { timeoutMs: 15_000 }), [Status.Unauthenticated, Status.ResourceExhausted]),
    onSuccess: ({ session }) => queryClient.setQueryData(sessionQuery.queryKey, (old) => old && { ...old, session, noAccounts: false }),
  })
  const form = useForm({
    defaultValues: { account: '', password: '' },
    onSubmit: ({ value }) => signIn.mutate({ account: value.account.trim(), password: value.password }),
  })

  return (
    <Center component="main" mih="100dvh" p="md">
      <Card withBorder w="100%" maw={400} p="xl">
        <Stack gap="md">
          <Group gap="xs">
            <IconShieldHalf size={28} color="var(--color-accent)" aria-hidden />
            <Title order={1} size="h2">Sign in to Wardeon</Title>
          </Group>
          {noAccounts && (
            <Alert color="gray" title="Nobody can sign in yet">
              <Text size="sm">Add an account on the hub's host. This prints its password:</Text>
              <Code block mt="xs">sudo wardeon-hub account add YOUR_NAME</Code>
            </Alert>
          )}
          <form
            onSubmit={(e) => {
              e.preventDefault()
              void form.handleSubmit()
            }}
          >
            <Stack gap="md">
              <form.Field name="account" validators={{ onSubmit: ({ value }) => (value.trim() === '' ? 'Type the name of your account.' : undefined) }}>
                {(field) => (
                  <TextInput
                    label="Account"
                    autoComplete="username"
                    autoCapitalize="none"
                    spellCheck={false}
                    autoFocus
                    maxLength={MAX_NAME}
                    value={field.state.value}
                    onChange={(e) => field.handleChange(e.currentTarget.value)}
                    error={field.state.meta.errors[0]}
                  />
                )}
              </form.Field>
              <form.Field name="password" validators={{ onSubmit: ({ value }) => (value === '' ? 'Type your password.' : undefined) }}>
                {(field) => (
                  <PasswordInput
                    label="Password"
                    autoComplete="current-password"
                    maxLength={MAX_PASSWORD}
                    value={field.state.value}
                    onChange={(e) => field.handleChange(e.currentTarget.value)}
                    error={field.state.meta.errors[0]}
                  />
                )}
              </form.Field>
              {signIn.isError && <Alert color="red" title="You are not signed in" role="alert">{signIn.error.message}</Alert>}
              <Button type="submit" loading={signIn.isPending}>Sign in</Button>
            </Stack>
          </form>
        </Stack>
      </Card>
    </Center>
  )
}
