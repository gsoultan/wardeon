// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// The page in place of all others while nobody is signed in: a name and a
// password, and then the account's second factor.

import { Alert, Button, Card, Center, Code, Loader, PasswordInput, Stack, Text, TextInput } from '@mantine/core'
import { notifications } from '@mantine/notifications'
import { Code as Status } from '@connectrpc/connect'
import { useForm } from '@tanstack/react-form'
import { useMutation } from '@tanstack/react-query'
import { lazy, Suspense, useState } from 'react'
import { CodeInput } from '../components/SecondFactor'
import { Heading, OtherAccount } from '../components/SignInParts'
import { NextStep, type GetSessionResponse } from '../gen/wardeon/v1/access_pb'
import { MAX_NAME } from '../lib/agents'
import { codeProblem, recoveryProblem } from '../lib/factor'
import { access, call } from '../lib/hub'
import { halfWay, signedIn, startAgain } from '../queryClient'

/** The hub's own limit. */
const MAX_PASSWORD = 256

const SetUpFactor = lazy(() => import('../components/SetUpFactor'))

export default function SignIn({ noAccounts, nextStep, account }: GetSessionResponse) {
  return (
    <Center component="main" mih="100dvh" p="md">
      <Card withBorder w="100%" maw={nextStep === NextStep.SET_UP ? 480 : 400} p="xl">
        <Stack gap="md">
          {nextStep === NextStep.UNSPECIFIED && <PasswordStep noAccounts={noAccounts} />}
          {nextStep === NextStep.CODE && <CodeStep account={account} />}
          {nextStep === NextStep.SET_UP && (
            <Suspense fallback={<Center h={240}><Loader size="sm" aria-label="Loading" /></Center>}>
              <SetUpFactor account={account} />
            </Suspense>
          )}
        </Stack>
      </Card>
    </Center>
  )
}

function PasswordStep({ noAccounts }: { noAccounts: boolean }) {
  const signIn = useMutation({
    mutationFn: (who: { account: string; password: string }) =>
      call(() => access.signIn(who, { timeoutMs: 15_000 }), [Status.Unauthenticated, Status.ResourceExhausted]),
    onSuccess: ({ nextStep }, { account }) => halfWay(account, nextStep),
  })
  const form = useForm({
    defaultValues: { account: '', password: '' },
    onSubmit: ({ value }) => signIn.mutate({ account: value.account.trim(), password: value.password }),
  })

  return (
    <>
      <Heading>Sign in to Wardeon</Heading>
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
    </>
  )
}

function CodeStep({ account }: { account: string }) {
  // Without the phone: a recovery code, which has letters too.
  const [recovery, setRecovery] = useState(false)
  const confirm = useMutation({
    mutationFn: (code: string) => call(() => access.confirmSignIn({ code }, { timeoutMs: 15_000 }), [Status.InvalidArgument, Status.ResourceExhausted]),
    onSuccess: ({ session }) => {
      signedIn(session)
      if (recovery && session) {
        notifications.show({
          title: `You have ${session.recoveryCodes} recovery ${session.recoveryCodes === 1 ? 'code' : 'codes'} left`,
          message: 'If your phone is gone, change your second factor in the menu with your name.',
          autoClose: 10_000,
        })
      }
    },
    onError: startAgain,
  })
  const form = useForm({ defaultValues: { code: '' }, onSubmit: ({ value }) => confirm.mutate(value.code) })
  const swap = () => {
    setRecovery(!recovery)
    form.reset()
    confirm.reset()
  }

  return (
    <>
      <Heading>Enter your code</Heading>
      <Text>Your password is right. Now the second factor of <Text span fw={600} style={{ wordBreak: 'break-all' }}>{account}</Text>.</Text>
      <form
        onSubmit={(e) => {
          e.preventDefault()
          void form.handleSubmit()
        }}
      >
        <Stack gap="md">
          <form.Field name="code" validators={{ onSubmit: ({ value }) => (recovery ? recoveryProblem(value) : codeProblem(value)) }}>
            {(field) => (
              <CodeInput
                // Another field, so it is focused again.
                key={String(recovery)}
                label={recovery ? 'Recovery code' : 'Code'}
                description={recovery ? 'One of those you kept when you set up the second factor. Each works once.' : 'The 6 digits your app shows for Wardeon.'}
                recovery={recovery}
                autoFocus
                value={field.state.value}
                onChange={field.handleChange}
                error={field.state.meta.errors[0]}
              />
            )}
          </form.Field>
          {confirm.isError && <Alert color="red" title="You are not signed in" role="alert">{confirm.error.message}</Alert>}
          <Button type="submit" loading={confirm.isPending}>Sign in</Button>
          <Button variant="subtle" onClick={swap}>{recovery ? 'Use the code of the app' : 'Sign in without your phone'}</Button>
        </Stack>
      </form>
      <OtherAccount account={account} />
    </>
  )
}
