// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { create } from 'zustand'

/** The time windows the console offers; a closed set, not free text. */
export const TIME_RANGES = ['1h', '24h', '7d', '30d'] as const
export type TimeRange = (typeof TIME_RANGES)[number]

interface UiState {
  timeRange: TimeRange
  setTimeRange: (r: TimeRange) => void
}

// View preferences only. Nothing about the session or the data lives here.
export const useUi = create<UiState>()((set) => ({
  timeRange: '24h',
  setTimeRange: (timeRange) => set({ timeRange }),
}))
