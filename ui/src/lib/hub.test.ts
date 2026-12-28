// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { expect, test } from 'bun:test'
import { Code, ConnectError } from '@connectrpc/connect'
import { ApiError } from './api'
import { call } from './hub'

test('a failed call shows a worded message, never the server text', async () => {
  const run = () => Promise.reject(new ConnectError('pq: relation "x" does not exist', Code.Internal))
  const err = await call(run).catch((e: unknown) => e)
  expect(err).toBeInstanceOf(ApiError)
  expect((err as Error).message).toBe('The request could not be completed.')
})

test('a lost session asks the analyst to sign in again', async () => {
  const err = await call(() => Promise.reject(new ConnectError('x', Code.Unauthenticated))).catch((e: unknown) => e)
  expect((err as Error).message).toBe('Your session has ended. Sign in again.')
})

test('a cancelled call stays a cancellation, so TanStack Query ignores it', async () => {
  const err = await call(() => Promise.reject(new ConnectError('x', Code.Canceled))).catch((e: unknown) => e)
  expect(err).toBeInstanceOf(ConnectError)
})
