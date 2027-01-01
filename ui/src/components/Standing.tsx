// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { Badge, Group, Text } from '@mantine/core'
import { AlertStatus, type Work } from '../gen/wardeon/v1/detection_pb'
import { STATUS, VERDICT } from '../lib/work'

/** Where people are with an alert: its status, what it turned out to be, and who looks after it. */
export function Standing({ work, inline = false }: { work: Work | undefined; inline?: boolean }) {
  const { label, color } = STATUS[work?.status ?? AlertStatus.NEW]
  const verdict = VERDICT[work?.verdict ?? 0]
  const owner = work?.owner ?? ''
  // In a table the column says what the name is; in a line nothing does.
  const who = owner === '' || !inline ? owner : work?.status === AlertStatus.CLOSED ? `looked after by ${owner}` : `${owner} looks after it`
  const more = [verdict, who].filter((t) => t !== '').join(', ')
  const badge = <Badge variant="light" miw="max-content" color={color}>{label}</Badge>
  const text = more !== '' && <Text size="sm" c="dimmed" style={{ wordBreak: 'break-word' }}>{more}</Text>

  return inline ? <Group gap="xs">{badge}{text}</Group> : <>{badge}{text}</>
}
