// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// Every request carries the HttpOnly session cookie and nothing else: no
// token is ever kept in localStorage or sessionStorage, because the console
// shows text written by hosts an attacker may control.

/** An error whose message is fit to show an analyst. */
export class ApiError extends Error {
  /** @param signedOut the hub no longer knows this session. */
  constructor(message: string, readonly signedOut = false) {
    super(message)
  }
}
