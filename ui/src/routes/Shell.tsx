// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { AppShell, Burger, Group, NavLink, SegmentedControl, Title } from '@mantine/core'
import { useDisclosure } from '@mantine/hooks'
import { IconActivity, IconAlertTriangle, IconDashboard, IconListCheck, IconSearch, IconShieldHalf } from '@tabler/icons-react'
import { Link, Outlet, useRouterState } from '@tanstack/react-router'
import { TIME_RANGES, useUi, type TimeRange } from '../store/ui'

const NAV = [
  { to: '/', label: 'Overview', icon: IconDashboard },
  { to: '/alerts', label: 'Alerts', icon: IconAlertTriangle },
  { to: '/events', label: 'Live events', icon: IconActivity },
  { to: '/search', label: 'Search', icon: IconSearch },
  { to: '/rules', label: 'Rules', icon: IconListCheck },
] as const

export function Shell() {
  const [opened, { toggle, close }] = useDisclosure()
  const path = useRouterState({ select: (s) => s.location.pathname })
  const timeRange = useUi((s) => s.timeRange)
  const setTimeRange = useUi((s) => s.setTimeRange)

  return (
    <AppShell
      header={{ height: 56 }}
      navbar={{ width: 232, breakpoint: 'sm', collapsed: { mobile: !opened } }}
      padding="lg"
    >
      <AppShell.Header px="md">
        <Group h="100%" justify="space-between" wrap="nowrap">
          <Group gap="xs" wrap="nowrap">
            <Burger opened={opened} onClick={toggle} hiddenFrom="sm" size="sm" aria-label="Open navigation" />
            <IconShieldHalf size={24} color="var(--color-accent)" aria-hidden />
            <Title order={3}>Wardeon</Title>
          </Group>
          <SegmentedControl
            aria-label="Time range"
            size="xs"
            value={timeRange}
            onChange={(v) => setTimeRange(v as TimeRange)}
            data={TIME_RANGES.map((r) => ({ value: r, label: r }))}
          />
        </Group>
      </AppShell.Header>
      <AppShell.Navbar p="sm">
        {NAV.map((item) => (
          <NavLink
            key={item.to}
            component={Link}
            to={item.to}
            label={item.label}
            leftSection={<item.icon size={18} aria-hidden />}
            active={path === item.to || (item.to !== '/' && path.startsWith(`${item.to}/`))}
            onClick={close}
          />
        ))}
      </AppShell.Navbar>
      <AppShell.Main>
        <Outlet />
      </AppShell.Main>
    </AppShell>
  )
}
