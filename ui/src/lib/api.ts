// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// Every request carries the HttpOnly session cookie and nothing else: no
// token is ever kept in localStorage or sessionStorage, because the console
// shows text written by hosts an attacker may control.

/** An error whose message is fit to show an analyst. */
export class ApiError extends Error {}

/** Messages by status, worded for a person; never the raw status line. */
function messageFor(status: number): string {
  if (status === 401) return 'Your session has ended. Sign in again.'
  if (status === 403) return 'Your role does not allow this.'
  if (status >= 500) return 'The hub could not answer. Try again in a moment.'
  return 'The request could not be completed.'
}

export async function getText(path: string, signal?: AbortSignal): Promise<string> {
  let res: Response
  try {
    res = await fetch(path, { credentials: 'same-origin', ...(signal ? { signal } : {}) })
  } catch {
    throw new ApiError('The hub is unreachable. Check that it is running.')
  }
  if (!res.ok) throw new ApiError(messageFor(res.status))
  return res.text()
}
