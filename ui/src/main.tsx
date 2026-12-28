// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import './styles.css'
import { MantineProvider } from '@mantine/core'
import { Notifications, notifications } from '@mantine/notifications'
import { QueryClientProvider } from '@tanstack/react-query'
import { RouterProvider } from '@tanstack/react-router'
import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { registerSW } from 'virtual:pwa-register'
import { queryClient } from './queryClient'
import { router } from './router'
import { theme } from './theme'

const el = document.getElementById('root')
if (el) {
  createRoot(el).render(
    <StrictMode>
      <MantineProvider theme={theme} defaultColorScheme="dark">
        <Notifications limit={3} />
        <QueryClientProvider client={queryClient}>
          <RouterProvider router={router} />
        </QueryClientProvider>
      </MantineProvider>
    </StrictMode>,
  )
}

// A new console version waits for the analyst: reloading mid-investigation
// would lose their place, so the update is offered, not forced.
const update = registerSW({
  onNeedRefresh() {
    notifications.show({
      id: 'update',
      autoClose: false,
      title: 'A new version of the console is ready',
      message: 'Click here to reload when you are at a good point.',
      onClick: () => void update(true),
    })
  },
})
