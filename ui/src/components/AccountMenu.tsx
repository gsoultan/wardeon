// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// Who is signed in, and what they can do about it.

import { Button, Loader, Menu, Modal, Text } from '@mantine/core'
import { useDisclosure } from '@mantine/hooks'
import { notifications } from '@mantine/notifications'
import { IconDeviceMobile, IconKey, IconLifebuoy, IconLogout, IconUser } from '@tabler/icons-react'
import { useMutation } from '@tanstack/react-query'
import { lazy, Suspense, useState } from 'react'
import { Role, type Session } from '../gen/wardeon/v1/access_pb'
import { access, call } from '../lib/hub'
import { signedOut } from '../queryClient'

const ChangePassword = lazy(() => import('./ChangePassword'))
const ChangeFactor = lazy(() => import('./ChangeFactor'))

const ROLE: Record<Role, string> = {
  [Role.UNSPECIFIED]: 'unknown',
  [Role.VIEWER]: 'viewer',
  [Role.ANALYST]: 'analyst',
  [Role.ADMIN]: 'administrator',
}

/** From here on the menu points at how few recovery codes are left. */
const FEW = 3

export function AccountMenu({ session }: { session: Session }) {
  const [changing, change] = useDisclosure()
  const [factorOpened, factor] = useDisclosure()
  // Kept while the dialog closes, so what it shows does not change then.
  const [codesOnly, setCodesOnly] = useState(false)
  const openFactor = (codes: boolean) => {
    setCodesOnly(codes)
    factor.open()
  }
  const signOut = useMutation({
    mutationFn: () => call(() => access.signOut({}, { timeoutMs: 10_000 })),
    onSuccess: signedOut,
    onError: (e) => notifications.show({ color: 'red', title: 'You are still signed in', message: e.message }),
  })

  return (
    <>
      <Menu position="bottom-end" width={260}>
        <Menu.Target>
          <Button variant="subtle" color="gray" size="xs" leftSection={<IconUser size={16} aria-hidden />} loading={signOut.isPending} maw={200} aria-label={`Account ${session.account}`}>
            <Text span size="sm" truncate visibleFrom="xs">{session.account}</Text>
          </Button>
        </Menu.Target>
        <Menu.Dropdown>
          <Menu.Label style={{ wordBreak: 'break-all' }}>{session.account}, {ROLE[session.role]}</Menu.Label>
          <Menu.Item leftSection={<IconKey size={16} aria-hidden />} onClick={change.open}>Change password</Menu.Item>
          <Menu.Item leftSection={<IconDeviceMobile size={16} aria-hidden />} onClick={() => openFactor(false)}>Change second factor</Menu.Item>
          <Menu.Item
            leftSection={<IconLifebuoy size={16} aria-hidden />}
            rightSection={<Text size="xs" c={session.recoveryCodes <= FEW ? 'yellow' : 'dimmed'}>{session.recoveryCodes} left</Text>}
            onClick={() => openFactor(true)}
          >
            New recovery codes
          </Menu.Item>
          <Menu.Item leftSection={<IconLogout size={16} aria-hidden />} onClick={() => signOut.mutate()}>Sign out</Menu.Item>
        </Menu.Dropdown>
      </Menu>
      <Modal opened={changing} onClose={change.close} title="Change password">
        <Suspense fallback={<Loader size="sm" aria-label="Loading" />}>
          <ChangePassword account={session.account} done={change.close} />
        </Suspense>
      </Modal>
      {/* Recovery codes are shown once, so a stray click must not take them away. */}
      <Modal
        opened={factorOpened}
        onClose={factor.close}
        title={codesOnly ? 'New recovery codes' : 'Change second factor'}
        closeOnClickOutside={false}
        closeOnEscape={false}
      >
        <Suspense fallback={<Loader size="sm" aria-label="Loading" />}>
          <ChangeFactor account={session.account} codesOnly={codesOnly} done={factor.close} />
        </Suspense>
      </Modal>
    </>
  )
}
