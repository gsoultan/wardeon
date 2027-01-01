// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { useDebouncedCallback } from '@mantine/hooks'
import { useEffect, useRef, useState } from 'react'

/**
 * Text that is typed into a filter whose value, `q`, stands in the address:
 * `go` puts it there once nobody types. Then a list can be linked to, and is
 * as it was when somebody goes back to it.
 */
export function useTyped(q: string, go: (q: string) => void) {
  const [typed, setTyped] = useState(q)
  // What is in the address because it was typed here.
  const own = useRef(q)
  const later = useDebouncedCallback((text: string) => {
    own.current = text.trim()
    go(own.current)
  }, 250)
  useEffect(() => {
    if (q === own.current) return
    own.current = q
    setTyped(q)
  }, [q])

  return [typed, (text: string) => { setTyped(text); later(text) }] as const
}
