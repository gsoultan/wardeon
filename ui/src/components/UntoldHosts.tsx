// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { Alert } from '@mantine/core'
import { UNTOLD } from '../lib/configuration'
import { count } from '../lib/format'

/** Says which hosts nothing is known of, and that no check holds because of that, or that there are no hosts. */
export function UntoldHosts({ hosts, untold, names }: { hosts: number; untold: number; names: readonly string[] }) {
  if (hosts + untold === 0) return <Alert color="gray" title="No hosts yet">{UNTOLD} Until then only what is so for all of Wardeon is known.</Alert>
  if (untold === 0) return null
  const more = untold - names.length
  return (
    <Alert color="yellow" title={`${count(untold, 'host')} did not tell how ${untold === 1 ? 'it is' : 'they are'} set up`} style={{ wordBreak: 'break-word' }}>
      {names.join(', ')}{more > 0 && ` and ${more.toLocaleString()} more`}. {UNTOLD} Until then no requirement holds that depends on a check.
    </Alert>
  )
}
