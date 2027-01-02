// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// A chart over time: columns that stand on each other where the parts make up
// the whole, and lines where they do not. The names come from events, so they
// are rendered as text only.

import { Box, Group, Paper, Stack, Text } from '@mantine/core'
import { useElementSize } from '@mantine/hooks'
import { useState, type KeyboardEvent, type PointerEvent } from 'react'
import { marks, runs, span, times } from '../lib/charts'
import type { Series } from '../lib/dashboards'

const HEIGHT = 200
const TOP = 8
const BOTTOM = 22
const LEFT = 52
const RIGHT = 8
const THICKEST = 24
/** Room for what is written under the chart once. */
const LABEL = 74

const GRID = 'var(--mantine-color-dark-4)'
const BASE = 'var(--mantine-color-dark-2)'

interface Props {
  title: string
  lines: readonly Series[]
  isStacked: boolean
  isBytes: boolean
  /** When the first step begins and how long each is, in milliseconds. */
  first: number
  each: number
  count: number
  /** A number for the axis, and as it is read. */
  short: (n: number) => string
  figure: (n: number) => string
}

export function TimeChart({ title, lines, isStacked, isBytes, first, each, count, short, figure }: Props) {
  const { ref, width } = useElementSize()
  const [at, setAt] = useState<number | null>(null)
  const inner = Math.max(0, width - LEFT - RIGHT)
  const band = count === 0 ? 0 : inner / count
  const high = HEIGHT - TOP - BOTTOM
  const steps = Array.from({ length: count }, (_, i) => i)
  const most = Math.max(0, ...steps.map((i) => (isStacked ? lines.reduce((sum, l) => sum + (l.steps[i] ?? 0), 0) : Math.max(0, ...lines.map((l) => l.steps[i] || 0)))))
  const axis = marks(most, isBytes)
  const end = axis.at(-1) ?? 1
  const y = (n: number) => TOP + high * (1 - n / end)
  const x = (i: number) => LEFT + band * (i + 0.5)
  const shown = at !== null && at < count ? at : null

  const point = (e: PointerEvent<SVGSVGElement>) => {
    const i = Math.floor((e.clientX - e.currentTarget.getBoundingClientRect().left - LEFT) / Math.max(band, 0.001))
    setAt(i >= 0 && i < count ? i : null)
  }
  const press = (e: KeyboardEvent) => {
    const to = { ArrowLeft: (shown ?? count) - 1, ArrowRight: (shown ?? -1) + 1, Home: 0, End: count - 1 }[e.key]
    if (e.key === 'Escape') setAt(null)
    if (to === undefined) return
    e.preventDefault()
    setAt(Math.min(count - 1, Math.max(0, to)))
  }

  return (
    <Stack gap="xs">
      {/* The arrow keys go through the steps, as the pointer does. */}
      <Box ref={ref} pos="relative" tabIndex={0} role="group" aria-label={`${title}, a chart over time. The arrow keys read it step by step.`} onKeyDown={press} onBlur={() => setAt(null)}>
        <svg width="100%" height={HEIGHT} {...(width > 0 && { viewBox: `0 0 ${width} ${HEIGHT}` })} aria-hidden onPointerMove={point} onPointerDown={point} onPointerLeave={() => setAt(null)} style={{ display: 'block' }}>
          {axis.map((n) => (
            <g key={n}>
              <line x1={LEFT} x2={LEFT + inner} y1={y(n)} y2={y(n)} stroke={n === 0 ? BASE : GRID} />
              <text x={LEFT - 8} y={y(n)} dy="0.32em" textAnchor="end" fontSize={11} fill="var(--mantine-color-dimmed)">{short(n)}</text>
            </g>
          ))}
          {times(first, each, count, Math.max(1, Math.floor(inner / LABEL))).map((m) => {
            const from = LEFT + band * m.step
            return from > LEFT + inner - 24 ? null : <text key={m.step} x={from} y={HEIGHT - 6} textAnchor={from < LEFT + 16 ? 'start' : 'middle'} fontSize={11} fill="var(--mantine-color-dimmed)">{m.label}</text>
          })}
          {shown !== null && <rect x={LEFT + band * shown} y={TOP} width={band} height={high} fill="var(--mantine-color-default-hover)" />}
          {inner > 0 && (isStacked ? <Columns lines={lines} steps={steps} x={x} y={y} band={band} /> : <Lines lines={lines} x={x} y={y} at={shown} />)}
        </svg>
        {shown !== null && (
          <Paper withBorder shadow="md" p="xs" pos="absolute" top={TOP} maw={260} {...(x(shown) > width / 2 ? { right: width - x(shown) + band / 2 + 8 } : { left: x(shown) + band / 2 + 8 })} style={{ pointerEvents: 'none', zIndex: 1 }} role="status">
            <Text size="xs" c="dimmed">{span(first, each, shown)}</Text>
            {[...lines].reverse().map((l) => (
              <Group key={l.key} gap={6} wrap="nowrap">
                <Key color={l.color} />
                <Text size="xs" fw={600}>{figure(l.steps[shown] ?? 0)}</Text>
                <Text size="xs" truncate>{l.name}</Text>
              </Group>
            ))}
          </Paper>
        )}
      </Box>
      {lines.length > 1 && (
        <Group gap="4px 16px">
          {lines.map((l) => (
            <Group key={l.key} gap={6} wrap="nowrap" maw="100%">
              <Key color={l.color} />
              <Text size="xs" truncate title={l.name}>{l.name}</Text>
            </Group>
          ))}
        </Group>
      )}
    </Stack>
  )
}

function Key({ color }: { color: string }) {
  return <Box w={10} h={10} bg={color} bdrs={2} style={{ flexShrink: 0 }} aria-hidden />
}

interface Drawn {
  lines: readonly Series[]
  steps: readonly number[]
  x: (step: number) => number
  y: (n: number) => number
}

function Columns({ lines, steps, x, y, band }: Drawn & { band: number }) {
  const wide = Math.max(1, Math.min(THICKEST, band - 2))
  return steps.map((i) => {
    let below = 0
    const parts = lines.map((l) => {
      const from = below
      below += Math.max(0, l.steps[i] ?? 0)
      return { key: l.key, color: l.color, low: y(from), top: y(below) }
    }).filter((p) => p.low - p.top > 0)
    return (
      <g key={i}>
        {parts.map((p, n) => {
          const isLast = n === parts.length - 1
          // A part keeps a gap to the one on it, and a pixel of itself.
          const top = isLast ? Math.min(p.top, p.low - 1) : Math.min(p.top + 1, p.low - 1)
          const r = isLast ? Math.min(4, wide / 2, p.low - top) : 0
          return <path key={p.key} fill={p.color} d={`M${x(i) - wide / 2},${p.low}V${top + r}q0,${-r} ${r},${-r}h${wide - 2 * r}q${r},0 ${r},${r}V${p.low}Z`} />
        })}
      </g>
    )
  })
}

function Lines({ lines, x, y, at }: Omit<Drawn, 'steps'> & { at: number | null }) {
  return lines.map((l) => (
    <g key={l.key}>
      {/* A step without a number is a gap. One between two of them is a dot, as the ends are round. */}
      {runs(l.steps).map((run) => <polyline key={run[0]} fill="none" stroke={l.color} strokeWidth={run.length === 1 ? 6 : 2} strokeLinejoin="round" strokeLinecap="round" points={[...run, ...run.slice(-1)].map((i) => `${x(i)},${y(l.steps[i] ?? 0)}`).join(' ')} />)}
      {at !== null && !Number.isNaN(l.steps[at]) && <circle cx={x(at)} cy={y(l.steps[at] ?? 0)} r={4} fill={l.color} stroke="var(--mantine-color-body)" strokeWidth={2} />}
    </g>
  ))
}
