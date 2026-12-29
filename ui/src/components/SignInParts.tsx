// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// What the steps of signing in have in common.

import { Button, Group, Title } from '@mantine/core'
import { IconShieldHalf } from '@tabler/icons-react'
import { useMutation } from '@tanstack/react-query'
import { access, call } from '../lib/hub'
import { signedOut } from '../queryClient'

export function Heading({ children }: { children: string }) {
  return (
    <Group gap="xs" wrap="nowrap">
      <IconShieldHalf size={28} color="var(--color-accent)" aria-hidden />
      <Title order={1} size="h2">{children}</Title>
    </Group>
  )
}

/** The way back for who began to sign in with the wrong account. */
export function OtherAccount({ account }: { account: string }) {
  const leave = useMutation({
    mutationFn: () => call(() => access.signOut({}, { timeoutMs: 10_000 })),
    // If the hub does not hear of it, it forgets this in ten minutes.
    onSettled: signedOut,
  })
  return (
    <Button variant="subtle" color="gray" size="xs" loading={leave.isPending} onClick={() => leave.mutate()} h="auto" py={6} styles={{ label: { whiteSpace: 'normal', wordBreak: 'break-word', lineHeight: 1.5 } }}>
      Not {account}? Start again
    </Button>
  )
}
