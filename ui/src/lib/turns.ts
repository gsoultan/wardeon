// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// A few things at a time. The hub counts one panel after another, and refuses
// more than a few that wait: a dashboard has up to twenty.

const MAX_AT_ONCE = 2

/** Runs what it is given in the order it came, at most `most` at a time. */
export class Turns {
  private waiting: (() => void)[] = []
  private running = 0

  constructor(private readonly most: number) {}

  /** Runs `job` once it is its turn, or never if `signal` is aborted before. */
  async run<T>(signal: AbortSignal, job: () => Promise<T>): Promise<T> {
    await this.turn(signal)
    try {
      return await job()
    } finally {
      this.running -= 1
      this.waiting.shift()?.()
    }
  }

  private turn(signal: AbortSignal): Promise<void> {
    signal.throwIfAborted()
    if (this.running < this.most) {
      this.running += 1
      return Promise.resolve()
    }
    return new Promise((resolve, reject) => {
      const go = () => {
        signal.removeEventListener('abort', stop)
        this.running += 1
        resolve()
      }
      const stop = () => {
        this.waiting = this.waiting.filter((w) => w !== go)
        reject(signal.reason as Error)
      }
      this.waiting.push(go)
      signal.addEventListener('abort', stop, { once: true })
    })
  }
}

/** The counts of all panels. */
export const counts = new Turns(MAX_AT_ONCE)
