// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { Badge } from '@mantine/core'
import type { Severity as Level } from '../gen/wardeon/v1/ingest_pb'
import { SEVERITY } from '../lib/format'

/** A severity as a badge, wide enough for its word in any table column. */
export function Severity({ level }: { level: Level }) {
  return <Badge variant="light" color={SEVERITY[level].color} miw="max-content">{SEVERITY[level].label}</Badge>
}
