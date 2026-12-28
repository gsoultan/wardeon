// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { bin, type HistogramRequest } from './histogram'

// Binning a large result on the main thread would freeze the console while
// an analyst scrolls; here it costs the UI nothing. The counts buffer is
// transferred, not copied.
self.onmessage = (e: MessageEvent<HistogramRequest>) => {
  const res = bin(e.data)
  if (res.ok) postMessage(res, { transfer: [res.counts.buffer] })
  else postMessage(res)
}
