// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// Bins event times into equal buckets. Pure, so it runs the same in the
// worker and in tests.

/** The most times one request may bin; more are refused, not truncated. */
export const MAX_TIMES = 200_000
/** The most buckets a histogram may have. */
export const MAX_BUCKETS = 500

export interface HistogramRequest {
  id: number
  times: Float64Array
  from: number
  to: number
  buckets: number
}

export type HistogramResponse =
  | { id: number; ok: true; counts: Uint32Array }
  | { id: number; ok: false; error: string }

export function bin(req: HistogramRequest): HistogramResponse {
  const { id, times, from, to, buckets } = req
  if (times.length > MAX_TIMES) return { id, ok: false, error: 'Too many events to chart; narrow the time range.' }
  if (!Number.isInteger(buckets) || buckets < 1 || buckets > MAX_BUCKETS || !(to > from)) {
    return { id, ok: false, error: 'The chart settings are not valid.' }
  }
  const counts = new Uint32Array(buckets)
  const width = (to - from) / buckets
  for (const t of times) {
    if (t < from || t >= to) continue
    const i = Math.min(buckets - 1, Math.floor((t - from) / width))
    counts[i] = (counts[i] ?? 0) + 1
  }
  return { id, ok: true, counts }
}
