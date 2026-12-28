// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { useEffect, useRef, useState } from 'react'
import type { HistogramResponse } from '../workers/histogram'

type State = { status: 'idle' } | { status: 'ready'; counts: Uint32Array } | { status: 'error'; error: string }

/** Bins `times` in a Web Worker. One worker per mounted chart, terminated on unmount. */
export function useHistogram(times: Float64Array | null, from: number, to: number, buckets: number): State {
  const worker = useRef<Worker | null>(null)
  const seq = useRef(0)
  const [state, setState] = useState<State>({ status: 'idle' })

  useEffect(() => {
    const w = new Worker(new URL('../workers/histogram.worker.ts', import.meta.url), { type: 'module' })
    worker.current = w
    w.onmessage = (e: MessageEvent<HistogramResponse>) => {
      // A reply to an older request arrives after a newer one was sent: drop it.
      if (e.data.id !== seq.current) return
      setState(e.data.ok ? { status: 'ready', counts: e.data.counts } : { status: 'error', error: e.data.error })
    }
    return () => {
      w.terminate()
      worker.current = null
    }
  }, [])

  useEffect(() => {
    if (!times || !worker.current) return
    seq.current += 1
    worker.current.postMessage({ id: seq.current, times, from, to, buckets })
  }, [times, from, to, buckets])

  return state
}
