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
  expect((err as ApiError).message).toBe('Your session has ended. Sign in again.')
  expect((err as ApiError).signedOut).toBe(true)
  // A wrong password is not the end of a session.
  const wrong = () => Promise.reject(new ConnectError('the name or the password is not right', Code.Unauthenticated))
  const said = await call(wrong, [Code.Unauthenticated]).catch((e: unknown) => e)
  expect((said as ApiError).message).toBe('The name or the password is not right.')
  expect((said as ApiError).signedOut).toBe(false)
})

test('a cancelled call stays a cancellation, so TanStack Query ignores it', async () => {
  const err = await call(() => Promise.reject(new ConnectError('x', Code.Canceled))).catch((e: unknown) => e)
  expect(err).toBeInstanceOf(ConnectError)
})

test('what is wrong with a search is said in the hub\'s words, and only that', async () => {
  const bad = () => Promise.reject(new ConnectError('expected a value at character 5', Code.InvalidArgument))
  const err = await call(bad, [Code.InvalidArgument]).catch((e: unknown) => e)
  expect((err as Error).message).toBe('Expected a value at character 5.')
  const other = () => Promise.reject(new ConnectError('disk /dev/sda1 broke', Code.Internal))
  const hidden = await call(other, [Code.InvalidArgument]).catch((e: unknown) => e)
  expect((hidden as Error).message).toBe('The request could not be completed.')
})
