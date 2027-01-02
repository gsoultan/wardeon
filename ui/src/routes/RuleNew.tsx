// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// A new rule, from a short one that runs or as a copy of another.

import { Code as Status } from '@connectrpc/connect'
import { Alert, Breadcrumbs, Group, Loader, Stack, Text, Title } from '@mantine/core'
import { useQuery } from '@tanstack/react-query'
import { useSearch } from '@tanstack/react-router'
import { useState } from 'react'
import { RuleForm } from '../components/RuleForm'
import { TextLink } from '../components/TextLink'
import { Role } from '../gen/wardeon/v1/access_pb'
import { call, rules } from '../lib/hub'
import { blank, copied, newId, RULES } from '../lib/rules'
import { sessionQuery } from '../queryClient'

export default function RuleNew() {
  const { from = '' } = useSearch({ from: '/rules/new' })
  const [id] = useState(newId)
  const mayChange = useQuery(sessionQuery).data?.session?.role === Role.ADMIN
  const model = useQuery({
    queryKey: [...RULES, 'text', from],
    queryFn: ({ signal }) => call(() => rules.getRule({ id: from }, { signal, timeoutMs: 10_000 }), [Status.NotFound]),
    enabled: from !== '' && mayChange,
    staleTime: Infinity,
    gcTime: 0,
  })

  return (
    <Stack gap="lg">
      <Breadcrumbs>
        <TextLink to="/rules" size="sm">Rules</TextLink>
        <Text size="sm" c="dimmed">New</Text>
      </Breadcrumbs>
      <Title order={1}>Add a rule</Title>
      {!mayChange ? (
        <Alert color="gray" title="Your role does not allow this">An administrator can write rules.</Alert>
      ) : from === '' ? (
        <RuleForm key="blank" id="" text={blank(id)} changed={0n} />
      ) : model.isPending ? (
        <Group gap="xs"><Loader size="xs" /><Text>Loading the rule…</Text></Group>
      ) : model.isError ? (
        <Alert color="red" title="The rule could not be loaded">{model.error.message}</Alert>
      ) : model.data.text === '' ? (
        <Alert color="gray" title="The text is gone">The file it was read from is not in the folder any more.</Alert>
      ) : (
        <RuleForm key={from} id="" text={copied(model.data.text, id)} changed={0n} />
      )}
    </Stack>
  )
}
