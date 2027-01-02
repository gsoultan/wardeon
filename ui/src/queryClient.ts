// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { notifications } from '@mantine/notifications'
import { MutationCache, QueryCache, QueryClient, queryOptions } from '@tanstack/react-query'
import { NextStep, type Session } from './gen/wardeon/v1/access_pb'
import { ApiError } from './lib/api'
import { access, call, hub } from './lib/hub'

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

/** Who is signed in, or half way. Asked once; signing in and out changes the answer. */
export const sessionQuery = queryOptions({
  queryKey: ['access', 'session'],
  queryFn: ({ signal }) => call(() => access.getSession({}, { signal, timeoutMs: 10_000 })),
  staleTime: Infinity,
  gcTime: Infinity,
})

/** How the hub is. The overview asks again and again, and the rest once. */
export const statusQuery = queryOptions({
  queryKey: ['hub', 'status'],
  queryFn: ({ signal }) => call(() => hub.getStatus({}, { signal, timeoutMs: 5_000 })),
})

/**
 * Shows the sign-in page and forgets everything the hub has said: events
 * and alerts must not stay behind on a shared machine.
 */
export function signedOut() {
  queryClient.setQueryData(sessionQuery.queryKey, (old) => old && { ...old, session: undefined, nextStep: NextStep.UNSPECIFIED, account: '' })
  queryClient.removeQueries({ predicate: (q) => q.queryKey[0] !== 'access' || q.queryKey[1] !== 'session' })
}

/** Shows the step after the password. */
export function halfWay(account: string, nextStep: NextStep) {
  queryClient.setQueryData(sessionQuery.queryKey, (old) => old && { ...old, session: undefined, noAccounts: false, nextStep, account })
}

/** Shows the console. */
export function signedIn(session: Session | undefined) {
  queryClient.setQueryData(sessionQuery.queryKey, (old) => old && { ...old, session, noAccounts: false, nextStep: NextStep.UNSPECIFIED, account: '' })
}

/** Records what is new about the session there is. */
export function sessionChanged(change: Partial<Pick<Session, 'recoveryCodes'>> | undefined) {
  queryClient.setQueryData(sessionQuery.queryKey, (old) => old?.session && { ...old, session: { ...old.session, ...change } })
}

/**
 * Says why the page is back at the password, for the steps after it. That
 * they are over has already brought it there.
 */
export function startAgain(err: Error) {
  if (err instanceof ApiError && err.signedOut) {
    notifications.show({ color: 'red', title: 'You are not signed in', message: 'It took too long. Start again with your password.' })
  }
}

function seeWhetherSignedOut(err: unknown) {
  if (err instanceof ApiError && err.signedOut) signedOut()
}
