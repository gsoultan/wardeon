// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// Adding an account in a cloud whose logs the hub reads, changing it, and
// removing it.

import { Alert, Button, Checkbox, Code, CopyButton, Group, Modal, PasswordInput, SimpleGrid, Stack, Text, TextInput } from '@mantine/core'
import { notifications } from '@mantine/notifications'
import { Code as Status } from '@connectrpc/connect'
import { useForm, useStore } from '@tanstack/react-form'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import type { CloudAccount, CloudAccountStatus } from '../gen/wardeon/v1/cloud_pb'
import { MAX_NAME } from '../lib/agents'
import { accountOf, isKept, MAX_BUCKET, MAX_KEY, MAX_PREFIX, MAX_REGION, policyFor, problems, sourceOf, valuesOf, type Values } from '../lib/clouds'
import { call, clouds } from '../lib/hub'
import { KEPT } from './ChannelFields'

/** What the Clouds page is asked to do, and to which account. */
export type Task = { do: 'add' } | { do: 'change' | 'remove'; account: CloudAccountStatus }

const TITLE = { add: 'Add a cloud account', change: 'Change a cloud account', remove: 'Remove a cloud account' }

/** What the hub knows of cloud accounts is under this key. */
export const CLOUDS = ['clouds'] as const

export function CloudDialog({ task, close }: { task: Task | null; close: () => void }) {
  return (
    <Modal opened={task !== null} onClose={close} title={task && TITLE[task.do]} size="lg">
      {task?.do === 'add' && <Edit before={undefined} close={close} />}
      {task?.do === 'change' && <Edit before={task.account.account} close={close} />}
      {task?.do === 'remove' && <Remove status={task.account} close={close} />}
    </Modal>
  )
}

/** Runs a change and has the accounts asked for again. */
export function useChange<T, R>(run: (input: T) => Promise<R>, onSuccess?: (result: R, input: T) => void) {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (input: T) => call(() => run(input), [Status.InvalidArgument]),
    onSuccess: (result, input) => {
      onSuccess?.(result, input)
      return client.invalidateQueries({ queryKey: CLOUDS })
    },
  })
}

function Edit({ before, close }: { before: CloudAccount | undefined; close: () => void }) {
  const save = useChange(
    (a: CloudAccount) => clouds.setCloudAccount({ account: a }, { timeoutMs: 10_000 }),
    (_, a) => {
      notifications.show({ title: before ? 'The account is changed' : 'The account is added', message: a.enabled ? 'The hub reads it now. This page says what came of it.' : 'It is off, so nothing is read.' })
      close()
    },
  )
  const form = useForm({ defaultValues: valuesOf(before), onSubmit: ({ value }) => save.mutate(accountOf(value, before?.id ?? 0n, before?.enabled ?? true)) })
  const keyId = useStore(form.store, (s) => s.values.keyId)
  const policy = useStore(form.store, (s) => policyFor(s.values))
  const guardduty = useStore(form.store, (s) => s.values.guardduty)
  const check = (name: keyof Values) => ({ onSubmit: () => problems(form.state.values, before)[name] })

  return (
    <form
      onSubmit={(e) => {
        e.preventDefault()
        void form.handleSubmit()
      }}
    >
      <Stack gap="md">
        {before === undefined && <Text size="sm">The hub reads what AWS writes to a bucket of yours every five minutes, and begins an hour back. In AWS that needs a trail in CloudTrail, or an export of GuardDuty to S3.</Text>}
        <form.Field name="name" validators={check('name')}>
          {(field) => <TextInput label="Name" description="Its events and alerts are found under it." placeholder="acme-aws" autoComplete="off" spellCheck={false} data-autofocus maxLength={MAX_NAME} value={field.state.value} onChange={(e) => field.handleChange(e.currentTarget.value)} error={field.state.meta.errors[0]} />}
        </form.Field>
        <SimpleGrid cols={{ base: 1, sm: 2 }}>
          <form.Field name="bucket" validators={check('bucket')}>
            {(field) => <TextInput label="Bucket" placeholder="my-trail" autoComplete="off" spellCheck={false} maxLength={MAX_BUCKET} value={field.state.value} onChange={(e) => field.handleChange(e.currentTarget.value)} error={field.state.meta.errors[0]} />}
          </form.Field>
          <form.Field name="region" validators={check('region')}>
            {(field) => <TextInput label="Region of the bucket" placeholder="eu-west-1" autoComplete="off" spellCheck={false} maxLength={MAX_REGION} value={field.state.value} onChange={(e) => field.handleChange(e.currentTarget.value)} error={field.state.meta.errors[0]} />}
          </form.Field>
        </SimpleGrid>
        <form.Field name="prefix">
          {(field) => <TextInput label="Folder" placeholder="logs/" description="What you typed as the prefix in AWS. Leave it empty if the folder AWSLogs is at the top of the bucket." autoComplete="off" spellCheck={false} maxLength={MAX_PREFIX} value={field.state.value} onChange={(e) => field.handleChange(e.currentTarget.value)} />}
        </form.Field>
        <form.Field name="cloudtrail">
          {(field) => <Checkbox label="CloudTrail" description="Every call to AWS: who did what, from where, and whether it worked." checked={field.state.value} onChange={(e) => field.handleChange(e.currentTarget.checked)} />}
        </form.Field>
        <form.Field name="guardduty" validators={check('guardduty')}>
          {(field) => <Checkbox label="GuardDuty" description="What AWS itself holds for an attack." checked={field.state.value} onChange={(e) => field.handleChange(e.currentTarget.checked)} error={field.state.meta.errors[0]} />}
        </form.Field>
        <SimpleGrid cols={{ base: 1, sm: 2 }}>
          <form.Field name="keyId" validators={check('keyId')}>
            {(field) => <TextInput label="ID of the access key" placeholder="AKIA…" autoComplete="off" spellCheck={false} maxLength={MAX_KEY} value={field.state.value} onChange={(e) => field.handleChange(e.currentTarget.value)} error={field.state.meta.errors[0]} />}
          </form.Field>
          <form.Field name="secret" validators={check('secret')}>
            {(field) => <PasswordInput label="Secret of the access key" placeholder={isKept({ keyId }, before) ? KEPT : undefined} autoComplete="new-password" maxLength={MAX_KEY} value={field.state.value} onChange={(e) => field.handleChange(e.currentTarget.value)} error={field.state.meta.errors[0]} />}
          </form.Field>
        </SimpleGrid>
        <Text size="sm">Make a user in IAM for this key that has this policy and nothing else:</Text>
        <Code block>{policy}</Code>
        <Group>
          <CopyButton value={policy}>
            {({ copied, copy }) => <Button variant="default" onClick={copy}>{copied ? 'Copied' : 'Copy the policy'}</Button>}
          </CopyButton>
        </Group>
        {!guardduty && <Text size="sm">If the trail encrypts its files with a key in KMS, allow <Code>kms:Decrypt</Code> on that key too.</Text>}
        {save.isError && <Alert color="red" title="The account is not saved" role="alert">{save.error.message}</Alert>}
        <Group justify="flex-end">
          <Button variant="default" onClick={close}>Cancel</Button>
          <Button type="submit" loading={save.isPending}>{before ? 'Save' : 'Add the account'}</Button>
        </Group>
      </Stack>
    </form>
  )
}

function Remove({ status, close }: { status: CloudAccountStatus; close: () => void }) {
  const name = status.account?.name ?? ''
  const remove = useChange(
    () => clouds.removeCloudAccount({ id: status.account?.id ?? 0n }, { timeoutMs: 10_000 }),
    () => {
      notifications.show({ title: 'The account is removed', message: 'Its events stay. Delete its access key in AWS.' })
      close()
    },
  )

  return (
    <Stack gap="md">
      <div>
        <Text fw={600} style={{ wordBreak: 'break-word' }}>{name}</Text>
        <Text size="sm" c="dimmed" style={{ wordBreak: 'break-word' }}>{sourceOf(status.account)}</Text>
      </div>
      <Text>What is done there raises no alert any more. The events that are stored stay, and nothing changes in the cloud.</Text>
      {remove.isError && <Alert color="red" title="The account is not removed" role="alert">{remove.error.message}</Alert>}
      <Group justify="flex-end">
        <Button variant="default" onClick={close}>Cancel</Button>
        <Button color="red" loading={remove.isPending} onClick={() => remove.mutate(undefined)}>Remove {name}</Button>
      </Group>
    </Stack>
  )
}
