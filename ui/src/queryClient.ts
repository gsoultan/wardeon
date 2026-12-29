// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { MutationCache, QueryCache, QueryClient, queryOptions } from '@tanstack/react-query'
import { ApiError } from './lib/api'
import { access, call } from './lib/hub'

// Bounded by design: unused results are dropped after five minutes, and a
// failed request is retried once, not three times, so a hub under load is
// not hit with a retry storm from every open console.
export const queryClient = new QueryClient({
  queryCache: new QueryCache({ onError: seeWhetherSignedOut }),
  mutationCache: new MutationCache({ onError: seeWhetherSignedOut }),
  defaultOptions: {
    queries: { staleTime: 15_000, gcTime: 5 * 60_000, retry: 1, refetchOnWindowFocus: false },
  },
})

/** Who is signed in. Asked once; signing in and out changes the answer. */
export const sessionQuery = queryOptions({
  queryKey: ['access', 'session'],
  queryFn: ({ signal }) => call(() => access.getSession({}, { signal, timeoutMs: 10_000 })),
  staleTime: Infinity,
  gcTime: Infinity,
})

/**
 * Shows the sign-in page and forgets everything the hub has said: events
 * and alerts must not stay behind on a shared machine.
 */
export function signedOut() {
  queryClient.setQueryData(sessionQuery.queryKey, (old) => old && { ...old, session: undefined })
  queryClient.removeQueries({ predicate: (q) => q.queryKey[0] !== 'access' || q.queryKey[1] !== 'session' })
}

function seeWhetherSignedOut(err: unknown) {
  if (err instanceof ApiError && err.signedOut) signedOut()
}
