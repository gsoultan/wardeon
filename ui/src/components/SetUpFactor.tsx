// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// The last step of the first sign-in of an account: its second factor, which
// every account must have.

import { Alert, Button, Stack, Text } from '@mantine/core'
import { Code as Status } from '@connectrpc/connect'
import { useForm } from '@tanstack/react-form'
import { useMutation } from '@tanstack/react-query'
import { codeProblem } from '../lib/factor'
import { access, call } from '../lib/hub'
import { signedIn, startAgain } from '../queryClient'
import { CodeInput, FactorKey, RecoveryCodes, useNewFactor } from './SecondFactor'
import { Heading, OtherAccount } from './SignInParts'

export default function SetUpFactor({ account }: { account: string }) {
  const factor = useNewFactor()
  const set = useMutation({
    mutationFn: (code: string) =>
      call(() => access.setSecondFactor({ secret: factor.data?.secret ?? '', code }, { timeoutMs: 15_000 }), [Status.InvalidArgument]),
    onError: startAgain,
  })
  const form = useForm({ defaultValues: { code: '' }, onSubmit: ({ value }) => set.mutate(value.code) })

  if (set.data) {
    return (
      <Stack gap="md">
        <Heading>Keep your recovery codes</Heading>
        <RecoveryCodes account={account} codes={set.data.recoveryCodes} done={() => signedIn(set.data.session)} />
      </Stack>
    )
  }
  return (
    <Stack gap="md">
      <Heading>Set up your second factor</Heading>
      <Text>Every account has one. From now on you sign in with your password and a code from an app on your phone, so a stolen password alone opens nothing.</Text>
      <FactorKey factor={factor} />
      <form
        onSubmit={(e) => {
          e.preventDefault()
          void form.handleSubmit()
        }}
      >
        <Stack gap="md">
          <form.Field name="code" validators={{ onSubmit: ({ value }) => codeProblem(value) }}>
            {(field) => (
              <CodeInput
                label="Code"
                description="The 6 digits the app shows once it has the key."
                value={field.state.value}
                onChange={field.handleChange}
                error={field.state.meta.errors[0]}
              />
            )}
          </form.Field>
          {set.isError && <Alert color="red" title="The second factor is not set up" role="alert">{set.error.message}</Alert>}
          <Button type="submit" loading={set.isPending} disabled={!factor.data}>Finish and sign in</Button>
        </Stack>
      </form>
      <OtherAccount account={account} />
    </Stack>
  )
}
