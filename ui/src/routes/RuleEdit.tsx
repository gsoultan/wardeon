// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// Changing a rule. One that came with Wardeon or from a file keeps what it
// was: what is written here runs in its place.

import { Code as Status } from '@connectrpc/connect'
import { Alert, Breadcrumbs, Group, Loader, Stack, Text, Title } from '@mantine/core'
import { useQuery } from '@tanstack/react-query'
import { useParams } from '@tanstack/react-router'
import { RuleForm } from '../components/RuleForm'
import { TextLink } from '../components/TextLink'
import { Role } from '../gen/wardeon/v1/access_pb'
import { call, rules } from '../lib/hub'
import { oneOf, RULES } from '../lib/rules'
import { sessionQuery } from '../queryClient'

export default function RuleEdit() {
  const { id } = useParams({ from: '/rules/$id/change' })
  const mayChange = useQuery(sessionQuery).data?.session?.role === Role.ADMIN
  const one = useQuery({
    queryKey: [...RULES, 'text', id],
    queryFn: ({ signal }) => call(() => rules.getRule({ id }, { signal, timeoutMs: 10_000 }), [Status.NotFound]),
    enabled: mayChange,
    // What is typed over must be what there is, and it is not asked for again meanwhile.
    staleTime: Infinity,
    gcTime: 0,
  })

  return (
    <Stack gap="lg">
      <Breadcrumbs>
        <TextLink to="/rules" size="sm">Rules</TextLink>
        <TextLink to="/rules/$id" params={{ id }} size="sm">Details</TextLink>
        <Text size="sm" c="dimmed">Change</Text>
      </Breadcrumbs>
      {!mayChange ? (
        <Alert color="gray" title="Your role does not allow this">An administrator can change rules.</Alert>
      ) : one.isPending ? (
        <Group gap="xs"><Loader size="xs" /><Text>Loading the rule…</Text></Group>
      ) : one.isError ? (
        <Alert color="red" title="The rule could not be loaded">{one.error.message}</Alert>
      ) : one.data.text === '' ? (
        <Alert color="gray" title="The text is gone">The file it was read from is not in the folder any more.</Alert>
      ) : (
        <>
          <Title order={1} style={{ wordBreak: 'break-word' }}>{one.data.rule?.title || id}</Title>
          {!one.data.rule?.own && <Text>This is {oneOf(one.data.rule?.origin ?? '')}. It stays as it is, and what you save here runs in its place until you remove it. An update of Wardeon does not change yours.</Text>}
          <RuleForm key={id} id={id} text={one.data.text} changed={one.data.changedUnixNanos} />
        </>
      )}
    </Stack>
  )
}
