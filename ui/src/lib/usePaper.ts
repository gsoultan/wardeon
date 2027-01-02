// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { useQueryClient, type Query } from '@tanstack/react-query'
import { useEffect, useState } from 'react'
import { flushSync } from 'react-dom'

/**
 * Paper is white, so the console is as light while it is printed. Gives since
 * when what is printed is known: the oldest answer of the queries that `is`
 * names, which must be the same function every time.
 */
export function usePaper(is: (q: Query) => boolean): Date | null {
  const [at, setAt] = useState<Date | null>(null)
  const client = useQueryClient()
  useEffect(() => {
    const page = document.documentElement
    const name = 'data-mantine-color-scheme'
    const before = page.getAttribute(name) ?? 'dark'
    const light = () => {
      page.setAttribute(name, 'light')
      // The browser draws the page as soon as this returns.
      const known = client.getQueryCache().findAll({ type: 'active', predicate: is }).map((q) => q.state.dataUpdatedAt).filter((t) => t > 0)
      flushSync(() => setAt(new Date(Math.min(Date.now(), ...known))))
    }
    const back = () => page.setAttribute(name, before)
    window.addEventListener('beforeprint', light)
    window.addEventListener('afterprint', back)
    return () => {
      window.removeEventListener('beforeprint', light)
      window.removeEventListener('afterprint', back)
      back()
    }
  }, [client, is])

  return at
}
