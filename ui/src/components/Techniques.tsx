// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// The techniques of ATT&CK that a rule or an alert names, each a way to its
// place on the map.

import { Badge, Group } from '@mantine/core'
import { titleOf } from '../lib/attack'
import { TextLink } from './TextLink'

export function Techniques({ ids }: { ids: readonly string[] }) {
  return (
    <Group gap={4}>
      {ids.map((id) => (
        <TextLink key={id} to="/attack" search={{ technique: id }}>
          <Badge variant="outline" color="teal" tt="none" style={{ cursor: 'pointer' }}>{titleOf(id)}</Badge>
        </TextLink>
      ))}
    </Group>
  )
}
