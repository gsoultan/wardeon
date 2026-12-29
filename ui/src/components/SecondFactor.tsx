// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// What setting a second factor up for the first time and changing it have in
// common: the key an app takes, and the recovery codes that come with it.

import { Alert, Button, Center, Code, CopyButton, Group, Loader, SimpleGrid, Stack, Text, TextInput } from '@mantine/core'
import { useQuery } from '@tanstack/react-query'
import type { NewSecondFactorResponse } from '../gen/wardeon/v1/access_pb'
import { grouped, recoveryFile } from '../lib/factor'
import { access, call } from '../lib/hub'
import { QrCode } from './QrCode'

/** The longest code the hub looks at. */
const MAX_CODE = 64

/** A new key from the hub. It counts once the hub has a code of it. */
export function useNewFactor() {
  return useQuery({
    queryKey: ['access', 'new-factor'],
    queryFn: ({ signal }) => call(() => access.newSecondFactor({}, { signal, timeoutMs: 10_000 })),
    // Another key while somebody scans this one would make theirs wrong.
    staleTime: Infinity,
    gcTime: 0,
  })
}

/** The key for the app, as a QR code and as text. */
export function FactorKey({ factor }: { factor: ReturnType<typeof useNewFactor> }) {
  if (factor.isPending) return <Center h={240}><Loader size="sm" aria-label="Loading" /></Center>
  if (factor.isError) {
    return (
      <Stack gap="md">
        <Alert color="red" title="There is no new key" role="alert">{factor.error.message}</Alert>
        <Button variant="default" loading={factor.isFetching} onClick={() => void factor.refetch()}>Try again</Button>
      </Stack>
    )
  }
  return <Key {...factor.data} />
}

function Key({ secret, uri }: NewSecondFactorResponse) {
  return (
    <Stack gap="xs">
      <Text size="sm">Scan this with an authenticator app, such as Google Authenticator, Microsoft Authenticator or your password manager.</Text>
      <Center><QrCode text={uri} label="QR code with the key for your app" size={208} /></Center>
      <Text size="sm">Or type this key in the app:</Text>
      <Group gap="xs" wrap="nowrap" align="stretch">
        <Code block flex={1} style={{ whiteSpace: 'pre-wrap' }}>{grouped(secret)}</Code>
        <CopyButton value={secret}>
          {({ copied, copy }) => <Button variant="default" h="auto" onClick={copy} aria-label="Copy the key">{copied ? 'Copied' : 'Copy'}</Button>}
        </CopyButton>
      </Group>
    </Stack>
  )
}

/** The field for a code. `recovery` is for the letters of a recovery code. */
export function CodeInput({ label, description, recovery = false, autoFocus = false, value, onChange, error }: {
  label: string
  description?: string
  recovery?: boolean
  autoFocus?: boolean
  value: string
  onChange: (value: string) => void
  error: string | undefined
}) {
  return (
    <TextInput
      label={label}
      description={description}
      // A phone shows its digits for this, and offers a code it knows.
      inputMode={recovery ? 'text' : 'numeric'}
      autoComplete={recovery ? 'off' : 'one-time-code'}
      autoCapitalize="none"
      spellCheck={false}
      autoFocus={autoFocus}
      maxLength={MAX_CODE}
      value={value}
      onChange={(e) => onChange(e.currentTarget.value)}
      error={error}
    />
  )
}

/** The recovery codes, which are shown this once. */
export function RecoveryCodes({ account, codes, done }: { account: string; codes: readonly string[]; done: () => void }) {
  const text = recoveryFile(account, window.location.host, codes)

  return (
    <Stack gap="md">
      <Text>Without your phone, one of these signs you in, together with your password. Each works once. Keep them where you keep important papers, not on the phone.</Text>
      <SimpleGrid cols={2} spacing="xs" component="ul" p={0} m={0} style={{ listStyle: 'none' }}>
        {codes.map((c) => <li key={c}><Code block ta="center">{c}</Code></li>)}
      </SimpleGrid>
      <Alert color="gray" title="They are not shown again">The hub keeps only hashes of them. You can make new ones from the menu with your name.</Alert>
      <Group justify="flex-end">
        <CopyButton value={text}>
          {({ copied, copy }) => <Button variant="default" onClick={copy}>{copied ? 'Copied' : 'Copy'}</Button>}
        </CopyButton>
        <Button variant="default" onClick={() => save(text)}>Save as a file</Button>
        <Button onClick={done}>I have them</Button>
      </Group>
    </Stack>
  )
}

function save(text: string) {
  const url = URL.createObjectURL(new Blob([text], { type: 'text/plain' }))
  const a = Object.assign(document.createElement('a'), { href: url, download: 'wardeon-recovery-codes.txt' })
  a.click()
  URL.revokeObjectURL(url)
}
