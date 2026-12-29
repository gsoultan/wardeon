// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { useMemo } from 'react'
import { qrCode } from '../lib/qr'

/** The empty margin the standard asks for, in modules. */
const MARGIN = 4

/** `text` as a QR code. Always dark on light: many cameras read no other. */
export function QrCode({ text, label, size }: { text: string; label: string; size: number }) {
  const { side, path } = useMemo(() => {
    const rows = qrCode(text)
    const path = rows.flatMap((row, y) => row.flatMap((dark, x) => (dark ? `M${x + MARGIN} ${y + MARGIN}h1v1h-1z` : []))).join('')
    return { side: rows.length + 2 * MARGIN, path }
  }, [text])

  return (
    <svg role="img" aria-label={label} width={size} height={size} viewBox={`0 0 ${side} ${side}`} shapeRendering="crispEdges">
      <rect width={side} height={side} fill="#fff" />
      <path d={path} fill="#000" />
    </svg>
  )
}
