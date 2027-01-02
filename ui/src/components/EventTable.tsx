// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// Events as rows. Everything shown here was written by a host or a client an
// attacker may control, so it is rendered as text only: React escapes it, and
// nothing here passes it to HTML or markdown.

import { ActionIcon, Code, Table, Text } from '@mantine/core'
import { IconChevronDown, IconChevronRight } from '@tabler/icons-react'
import { Fragment, useState } from 'react'
import type { Event } from '../gen/wardeon/v1/ingest_pb'
import { countryOf, isCountry } from '../lib/countries'
import { count, searchFor, time } from '../lib/format'
import { Severity } from './Severity'
import { TextLink } from './TextLink'

function host(e: Event): string {
  return e.fields.find((f) => f.name === 'host.name')?.value ?? '—'
}

export function EventTable({ events }: { events: readonly Event[] }) {
  const [open, setOpen] = useState<bigint | null>(null)

  return (
    <Table.ScrollContainer minWidth={820}>
      <Table highlightOnHover>
        <Table.Thead>
          <Table.Tr>
            <Table.Th w={40} aria-label="Fields" />
            <Table.Th>Time</Table.Th>
            <Table.Th>Severity</Table.Th>
            <Table.Th>Host</Table.Th>
            <Table.Th>Source</Table.Th>
            <Table.Th w="60%">Message</Table.Th>
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {events.map((e) => {
            const shown = open === e.id
            return (
              <Fragment key={String(e.id)}>
                <Table.Tr>
                  <Table.Td>
                    <ActionIcon
                      variant="subtle"
                      color="gray"
                      aria-expanded={shown}
                      aria-label={shown ? 'Hide fields' : 'Show fields'}
                      onClick={() => setOpen(shown ? null : e.id)}
                    >
                      {shown ? <IconChevronDown size={16} aria-hidden /> : <IconChevronRight size={16} aria-hidden />}
                    </ActionIcon>
                  </Table.Td>
                  <Table.Td><Text size="sm" ff="monospace" style={{ whiteSpace: 'nowrap' }}>{time(e.timeUnixNanos)}</Text></Table.Td>
                  <Table.Td><Severity level={e.severity} /></Table.Td>
                  <Table.Td><Text size="sm" truncate maw={180} title={host(e)}>{host(e)}</Text></Table.Td>
                  <Table.Td><Text size="sm" truncate maw={140} title={e.source}>{e.source}</Text></Table.Td>
                  <Table.Td>
                    <Code block style={{ whiteSpace: 'pre-wrap', wordBreak: 'break-all' }}>{e.message}</Code>
                    {e.lost > 0 && <Text size="xs" c="dimmed">{count(e.lost, 'part')} cut to fit limits</Text>}
                  </Table.Td>
                </Table.Tr>
                {shown && (
                  <Table.Tr>
                    <Table.Td />
                    <Table.Td colSpan={5}><Fields event={e} /></Table.Td>
                  </Table.Tr>
                )}
              </Fragment>
            )
          })}
        </Table.Tbody>
      </Table>
    </Table.ScrollContainer>
  )
}

function Fields({ event }: { event: Event }) {
  return (
    <>
      <Text size="sm" c="dimmed" mb="xs">Select a value to search for it.</Text>
      <Table withRowBorders={false} verticalSpacing={4} layout="fixed">
        <Table.Tbody>
          {event.fields.map((f, i) => (
            <Table.Tr key={i}>
              <Table.Th w={240} scope="row"><Text size="sm" ff="monospace" c="dimmed" style={{ wordBreak: 'break-all' }}>{f.name}</Text></Table.Th>
              <Table.Td>
                <TextLink to="/search" search={{ q: searchFor(f.name, f.value) }} size="sm" ff="monospace" style={{ wordBreak: 'break-all' }}>
                  {f.value === '' ? '(empty)' : f.value}
                </TextLink>
                {isCountry(f.name) && <Text span size="sm" c="dimmed"> {countryOf(f.value)}</Text>}
              </Table.Td>
            </Table.Tr>
          ))}
        </Table.Tbody>
      </Table>
    </>
  )
}
