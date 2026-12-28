// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { createTheme, type MantineColorsTuple } from '@mantine/core'

// Teal accent; severities are carried by lightness as well as hue so they
// stay distinct for colour-blind analysts.
const teal: MantineColorsTuple = [
  '#e6faf7', '#c8f0ea', '#97e2d8', '#63d3c4', '#3cc5b4',
  '#2bb3a3', '#1f9688', '#16786d', '#0e5b53', '#063f39',
]

export const theme = createTheme({
  primaryColor: 'teal',
  colors: { teal },
  fontFamily: 'Inter, ui-sans-serif, system-ui, sans-serif',
  fontFamilyMonospace: "'JetBrains Mono', ui-monospace, monospace",
  headings: { fontFamily: "'Space Grotesk', Inter, sans-serif" },
  defaultRadius: 'md',
})
