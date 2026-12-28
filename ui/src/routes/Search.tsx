// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { Alert, Button, Group, Stack, TextInput, Title } from '@mantine/core'
import { useForm } from '@tanstack/react-form'
import { useState } from 'react'

/** The longest query the console sends; the hub enforces its own limit too. */
const MAX_QUERY = 2000

export default function Search() {
  const [submitted, setSubmitted] = useState<string | null>(null)
  const form = useForm({
    defaultValues: { query: '' },
    onSubmit: ({ value }) => setSubmitted(value.query.trim()),
  })

  return (
    <Stack gap="lg">
      <Title order={1}>Search</Title>
      <form
        onSubmit={(e) => {
          e.preventDefault()
          void form.handleSubmit()
        }}
      >
        <form.Field
          name="query"
          validators={{
            onChange: ({ value }) =>
              value.trim() === '' ? 'Type a query, for example level>=error.' :
              value.length > MAX_QUERY ? `Keep the query under ${MAX_QUERY} characters.` : undefined,
          }}
        >
          {(field) => (
            <Group align="flex-start" wrap="nowrap">
              <TextInput
                label="Query"
                placeholder="since=24h source=sshd outcome=failure | count by source.ip"
                ff="monospace"
                style={{ flex: 1 }}
                value={field.state.value}
                onChange={(e) => field.handleChange(e.currentTarget.value)}
                onBlur={field.handleBlur}
                error={field.state.meta.isTouched ? field.state.meta.errors[0] : undefined}
              />
              <Button type="submit" mt={25}>Run</Button>
            </Group>
          )}
        </form.Field>
      </form>
      {submitted !== null && (
        <Alert color="gray" title="No results yet">
          The hub does not store events yet, so there is nothing to search. Search arrives with storage in phase 1.
        </Alert>
      )}
    </Stack>
  )
}
