// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { QueryClient } from '@tanstack/react-query'

// Bounded by design: unused results are dropped after five minutes, and a
// failed request is retried once, not three times, so a hub under load is
// not hit with a retry storm from every open console.
export const queryClient = new QueryClient({
  defaultOptions: {
    queries: { staleTime: 15_000, gcTime: 5 * 60_000, retry: 1, refetchOnWindowFocus: false },
  },
})
