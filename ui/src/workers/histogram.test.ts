// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { describe, expect, test } from 'bun:test'
import { bin, MAX_BUCKETS, MAX_TIMES } from './histogram'

describe('bin', () => {
  test('counts each time in its bucket and skips times outside the range', () => {
    const res = bin({ id: 1, times: new Float64Array([0, 1, 5, 9.99, 10, -1]), from: 0, to: 10, buckets: 2 })
    expect(res.ok && Array.from(res.counts)).toEqual([2, 2])
  })

  test('refuses more times than the limit rather than freezing on them', () => {
    const res = bin({ id: 1, times: new Float64Array(MAX_TIMES + 1), from: 0, to: 1, buckets: 1 })
    expect(res.ok).toBe(false)
  })

  test('refuses a bucket count or range that is not valid', () => {
    for (const [buckets, to] of [[0, 1], [MAX_BUCKETS + 1, 1], [1.5, 1], [1, 0]] as const) {
      expect(bin({ id: 1, times: new Float64Array(), from: 0, to, buckets }).ok).toBe(false)
    }
  })
})
