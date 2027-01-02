// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { Alert, Anchor, AppShell, Burger, Button, Center, Group, Loader, NavLink, SegmentedControl, Stack, Text, Title } from '@mantine/core'
import { useDisclosure } from '@mantine/hooks'
import { IconActivity, IconAlertTriangle, IconBell, IconBellOff, IconBug, IconCertificate, IconChartHistogram, IconCloud, IconDashboard, IconDownload, IconFileCheck, IconFlame, IconListCheck, IconPackages, IconReport, IconRobot, IconRouter, IconSearch, IconServer2, IconSettingsCheck, IconShieldBolt, IconShieldHalf, IconSpy, IconStack2, IconTargetArrow } from '@tabler/icons-react'
import { useQuery } from '@tanstack/react-query'
import { Link, Outlet, useRouterState } from '@tanstack/react-router'
import { lazy, Suspense } from 'react'
import { AccountMenu } from '../components/AccountMenu'
import { Role, type Session } from '../gen/wardeon/v1/access_pb'
import { sessionQuery, statusQuery } from '../queryClient'
import { TIME_RANGES, useUi, type TimeRange } from '../store/ui'

const NAV = [
  { to: '/', label: 'Overview', icon: IconDashboard },
  { to: '/alerts', label: 'Alerts', icon: IconAlertTriangle },
  { to: '/incidents', label: 'Incidents', icon: IconStack2 },
  { to: '/risk', label: 'Risk', icon: IconFlame },
  { to: '/responses', label: 'Responses', icon: IconShieldBolt },
  { to: '/events', label: 'Live events', icon: IconActivity },
  { to: '/search', label: 'Search', icon: IconSearch },
  { to: '/dashboards', label: 'Dashboards', icon: IconChartHistogram },
  { to: '/reports', label: 'Reports', icon: IconReport, admin: true },
  { to: '/files', label: 'File integrity', icon: IconFileCheck },
  { to: '/inventory', label: 'Inventory', icon: IconPackages },
  { to: '/vulnerabilities', label: 'Vulnerabilities', icon: IconBug },
  { to: '/configuration', label: 'Configuration', icon: IconSettingsCheck },
  { to: '/compliance', label: 'Compliance', icon: IconCertificate },
  { to: '/agents', label: 'Agents', icon: IconServer2 },
  { to: '/devices', label: 'Devices', icon: IconRouter },
  { to: '/clouds', label: 'Clouds', icon: IconCloud },
  { to: '/rules', label: 'Rules', icon: IconListCheck },
  { to: '/attack', label: 'ATT&CK map', icon: IconTargetArrow },
  { to: '/threats', label: 'Threat lists', icon: IconSpy },
  { to: '/playbooks', label: 'Playbooks', icon: IconRobot },
  { to: '/exceptions', label: 'Exceptions', icon: IconBellOff },
  { to: '/notifications', label: 'Notifications', icon: IconBell, admin: true },
  { to: '/updates', label: 'Updates', icon: IconDownload },
] as const

const SignIn = lazy(() => import('./SignIn'))

/** Every page for who is signed in, and the sign-in page for who is not. */
export function Shell() {
  const session = useQuery(sessionQuery)
  const waiting = <Center mih="100dvh"><Group gap="xs"><Loader size="sm" /><Text>Loading…</Text></Group></Center>

  if (session.isPending) return waiting
  if (session.isError) {
    return (
      <Center component="main" mih="100dvh" p="md">
        <Stack gap="md" maw={420}>
          <Alert color="red" title="Wardeon cannot be opened">{session.error.message}</Alert>
          <Button loading={session.isFetching} onClick={() => void session.refetch()}>Try again</Button>
        </Stack>
      </Center>
    )
  }
  if (session.data.session === undefined) return <Suspense fallback={waiting}><SignIn {...session.data} /></Suspense>
  return <Pages session={session.data.session} />
}

function Pages({ session }: { session: Session }) {
  const [opened, { toggle, close }] = useDisclosure()
  const path = useRouterState({ select: (s) => s.location.pathname })
  const timeRange = useUi((s) => s.timeRange)
  const setTimeRange = useUi((s) => s.setTimeRange)
  // Once, and again only until there is a list.
  const places = useQuery({
    ...statusQuery,
    staleTime: Infinity,
    refetchInterval: ({ state: { data } }) => (data && (!data.countries?.isOn || data.countries.ranges > 0) ? false : 30_000),
  }).data?.countries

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
          <Group gap="xs" wrap="nowrap">
            <SegmentedControl
              aria-label="Time range"
              size="xs"
              value={timeRange}
              onChange={(v) => setTimeRange(v as TimeRange)}
              data={TIME_RANGES.map((r) => ({ value: r, label: r }))}
            />
            <AccountMenu session={session} />
          </Group>
        </Group>
      </AppShell.Header>
      <AppShell.Navbar p="sm" style={{ overflowY: 'auto' }}>
        {NAV.filter((item) => !('admin' in item) || session.role === Role.ADMIN).map((item) => (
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
        {/* Who uses their list is asked to say so wherever it is used. */}
        {places?.isDbIp && places.ranges > 0 && (
          <Text size="xs" c="dimmed" mt="auto" pt="sm" px="sm">Countries: <Anchor href="https://db-ip.com" target="_blank" rel="noreferrer" size="xs">IP Geolocation by DB-IP</Anchor></Text>
        )}
      </AppShell.Navbar>
      <AppShell.Main>
        <Outlet />
      </AppShell.Main>
    </AppShell>
  )
}
