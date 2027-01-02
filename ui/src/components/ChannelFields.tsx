// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// What a channel of each kind is asked for.

import { Alert, Anchor, Button, Group, PasswordInput, Radio, Select, SimpleGrid, Stack, Text, TextInput } from '@mantine/core'
import { Code as Status } from '@connectrpc/connect'
import { IconSearch } from '@tabler/icons-react'
import { useStore } from '@tanstack/react-form'
import { useMutation } from '@tanstack/react-query'
import { MailSecurity, type Channel } from '../gen/wardeon/v1/notify_pb'
import { MAX_ADDRESSES, MAX_SECRET, MAX_URL, portFor } from '../lib/channels'
import { call, channels } from '../lib/hub'
import type { ChannelForm } from './ChannelDialog'

/** In place of a secret the hub has and does not tell. */
export const KEPT = 'Unchanged'

const SECURITY = [
  { value: String(MailSecurity.STARTTLS), label: 'STARTTLS, port 587' },
  { value: String(MailSecurity.TLS), label: 'TLS, port 465' },
  { value: String(MailSecurity.NONE), label: 'None, without a password' },
]

/** `id`: the channel there is, whose token may be used to look for chats. */
export function TelegramFields({ form, id }: { form: ChannelForm; id: bigint | undefined }) {
  const find = useMutation({
    mutationFn: (token: string) => call(() => channels.listTelegramChats({ token, channelId: id ?? 0n }, { timeoutMs: 30_000 }), [Status.FailedPrecondition, Status.ResourceExhausted]),
  })
  const chats = find.data?.chats

  return (
    <>
      <Text size="sm" c="dimmed">
        Write <Text span ff="monospace">/newbot</Text> to <Anchor href="https://t.me/BotFather" target="_blank" rel="noreferrer">@BotFather</Anchor> in Telegram to make a bot. Then add it to your group, or write to it, and find the chat here.
      </Text>
      <form.Field name="token">
        {(field) => (
          <PasswordInput
            label="Token of the bot"
            placeholder={id === undefined ? '123456:ABC-DEF' : KEPT}
            autoComplete="new-password"
            maxLength={MAX_SECRET}
            value={field.state.value}
            onChange={(e) => field.handleChange(e.currentTarget.value)}
            error={field.state.meta.errors[0]}
          />
        )}
      </form.Field>
      <form.Field name="chatId">
        {(field) => (
          <Stack gap="xs">
            <TextInput
              label="Chat"
              placeholder="-1001234567890, or @name of a public one"
              autoComplete="off"
              spellCheck={false}
              maxLength={65}
              value={field.state.value}
              onChange={(e) => field.handleChange(e.currentTarget.value)}
              error={field.state.meta.errors[0]}
            />
            <Group>
              <Button variant="default" size="xs" leftSection={<IconSearch size={16} aria-hidden />} loading={find.isPending} onClick={() => find.mutate(form.state.values.token.trim())}>Find the chat</Button>
            </Group>
            {find.isError && <Alert color="red" title="The chats could not be found" role="alert">{find.error.message}</Alert>}
            {chats?.length === 0 && <Alert color="gray" title="The bot has heard from no chat lately" role="status">Write something to it, or add it to a group, and look again.</Alert>}
            {chats !== undefined && chats.length > 0 && (
              <Radio.Group label="Chats the bot heard from lately" value={field.state.value} onChange={field.handleChange}>
                <Stack gap="xs" mt="xs">
                  {chats.map((c) => <Radio key={c.id} value={c.id} label={c.title} description={c.id} />)}
                </Stack>
              </Radio.Group>
            )}
          </Stack>
        )}
      </form.Field>
    </>
  )
}

/** `isKept`: the hub has a password already. */
export function EmailFields({ form, isKept }: { form: ChannelForm; isKept: boolean }) {
  const security = useStore(form.store, (s) => s.values.security)

  return (
    <>
      <form.Field name="host">
        {(field) => (
          <TextInput
            label="Mail server"
            description="The one your provider names for sending, over SMTP."
            placeholder="smtp.example.com"
            autoComplete="off"
            spellCheck={false}
            maxLength={253}
            value={field.state.value}
            onChange={(e) => field.handleChange(e.currentTarget.value)}
            error={field.state.meta.errors[0]}
          />
        )}
      </form.Field>
      <SimpleGrid cols={{ base: 1, sm: 2 }}>
        <form.Field name="security">
          {(field) => (
            <Select
              label="Encryption"
              data={SECURITY}
              allowDeselect={false}
              value={String(field.state.value)}
              onChange={(v) => {
                const to = Number(v) as MailSecurity
                field.handleChange(to)
                form.setFieldValue('port', (port) => portFor(to, port))
              }}
            />
          )}
        </form.Field>
        <form.Field name="port">
          {(field) => (
            <TextInput
              label="Port"
              inputMode="numeric"
              autoComplete="off"
              maxLength={5}
              value={field.state.value}
              onChange={(e) => field.handleChange(e.currentTarget.value.trim())}
              error={field.state.meta.errors[0]}
            />
          )}
        </form.Field>
        {security !== MailSecurity.NONE && (
          <>
            <form.Field name="user">
              {(field) => (
                <TextInput
                  label="Name to sign in with"
                  description="Empty if the server asks for none."
                  autoComplete="off"
                  spellCheck={false}
                  maxLength={MAX_SECRET}
                  value={field.state.value}
                  onChange={(e) => field.handleChange(e.currentTarget.value)}
                  error={field.state.meta.errors[0]}
                />
              )}
            </form.Field>
            <form.Field name="password">
              {(field) => (
                <PasswordInput
                  label="Password"
                  description="Many providers want an app password here."
                  placeholder={isKept ? KEPT : undefined}
                  autoComplete="new-password"
                  maxLength={MAX_SECRET}
                  value={field.state.value}
                  onChange={(e) => field.handleChange(e.currentTarget.value)}
                  error={field.state.meta.errors[0]}
                />
              )}
            </form.Field>
          </>
        )}
      </SimpleGrid>
      <form.Field name="from">
        {(field) => (
          <TextInput
            label="From"
            placeholder="wardeon@example.com"
            autoComplete="off"
            spellCheck={false}
            maxLength={254}
            value={field.state.value}
            onChange={(e) => field.handleChange(e.currentTarget.value)}
            error={field.state.meta.errors[0]}
          />
        )}
      </form.Field>
      <form.Field name="to">
        {(field) => (
          <TextInput
            label="To"
            description="Put a comma between several addresses."
            placeholder="you@example.com"
            autoComplete="off"
            spellCheck={false}
            maxLength={MAX_ADDRESSES * 256}
            value={field.state.value}
            onChange={(e) => field.handleChange(e.currentTarget.value)}
            error={field.state.meta.errors[0]}
          />
        )}
      </form.Field>
    </>
  )
}

export function WebhookFields({ form, before }: { form: ChannelForm; before: Channel | undefined }) {
  const kept = before?.to.case === 'webhook' ? before.to.value.origin : undefined

  return (
    <form.Field name="url">
      {(field) => (
        <TextInput
          label="Address"
          description={kept === undefined ? 'The hub posts each alert there as JSON, signed with a key you get in the next step.' : `Leave it empty to keep the one there is, at ${kept}. Another one gets another key.`}
          placeholder={kept === undefined ? 'https://example.com/hooks/wardeon' : KEPT}
          autoComplete="off"
          spellCheck={false}
          maxLength={MAX_URL}
          value={field.state.value}
          onChange={(e) => field.handleChange(e.currentTarget.value)}
          error={field.state.meta.errors[0]}
        />
      )}
    </form.Field>
  )
}
