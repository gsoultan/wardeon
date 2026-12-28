// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// The console's one Connect client. Calls go to the hub on the console's own
// origin with the HttpOnly session cookie, in the binary protobuf format:
// smaller on the wire and cheaper for the hub to decode than JSON.

import { Code, ConnectError, createClient } from '@connectrpc/connect'
import { createConnectTransport } from '@connectrpc/connect-web'
import { HubService } from '../gen/wardeon/v1/hub_pb'
import { ApiError } from './api'

/** `fetch` that always sends the session cookie and only to this origin. */
function sameOrigin(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
  return globalThis.fetch(input, { ...init, credentials: 'same-origin' })
}
// The wrapper keeps every static of the real fetch (such as Bun's preconnect).
const sameOriginFetch: typeof globalThis.fetch = Object.assign(sameOrigin, globalThis.fetch)

const transport = createConnectTransport({
  baseUrl: '/',
  useBinaryFormat: true,
  fetch: sameOriginFetch,
})

export const hub = createClient(HubService, transport)

/** A message fit for an analyst, never the raw code or server text. */
function messageFor(code: Code): string {
  switch (code) {
    case Code.Unauthenticated:
      return 'Your session has ended. Sign in again.'
    case Code.PermissionDenied:
      return 'Your role does not allow this.'
    case Code.Unavailable:
    case Code.Unknown:
      return 'The hub is unreachable. Check that it is running.'
    case Code.DeadlineExceeded:
      return 'The hub took too long to answer. Try again in a moment.'
    case Code.ResourceExhausted:
      return 'The hub is busy. Try again in a moment.'
    default:
      return 'The request could not be completed.'
  }
}

/** Runs a hub call and turns any failure into an {@link ApiError}. */
export async function call<T>(run: () => Promise<T>): Promise<T> {
  try {
    return await run()
  } catch (err) {
    if (err instanceof ConnectError && err.code === Code.Canceled) throw err
    throw new ApiError(messageFor(ConnectError.from(err).code))
  }
}
