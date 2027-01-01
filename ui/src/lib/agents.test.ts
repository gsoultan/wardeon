// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { expect, test } from 'bun:test'
import { agentSettings, isLoopback, nameProblem, programLine, windowsInstall } from './agents'

test('a name is what the hub takes, and nothing that needs quoting', () => {
  for (const name of ['web-01', 'gateon@edge-1', 'db_2.example.com:1+x', 'a'.repeat(128)]) expect(nameProblem(name)).toBeUndefined()
  for (const name of ['', 'a b', 'a\nWARDEON_AGENT_HUB=http://evil', 'é', '$(id)', 'a'.repeat(129)]) expect(nameProblem(name)).toBeString()
})

test('an address only this computer can reach is told from one others can', () => {
  for (const o of ['http://localhost:7880', 'http://127.0.0.1:7880', 'https://[::1]:7880', 'http://localhost']) expect(isLoopback(o)).toBe(true)
  for (const o of ['https://hub.example.com', 'http://10.0.0.5:7880', 'https://localhost.example.com', 'https://127.0.0.1.example.com']) expect(isLoopback(o)).toBe(false)
})

test('a Windows host gets its agent and the settings with one line', () => {
  expect(windowsInstall('0.2.1', 'https://hub.example.com', 'web-01', 'wardeon_agent_1')).toBe(
    'msiexec /i https://github.com/gsoultan/wardeon/releases/download/v0.2.1/wardeon-agent_0.2.1_amd64.msi /qb ' +
      'WARDEON_AGENT_HUB=https://hub.example.com WARDEON_AGENT_NAME=web-01 WARDEON_AGENT_KEY=wardeon_agent_1',
  )
})

test('a program is tried with one line', () => {
  expect(programLine('https://hub.example.com', 'wardeon_agent_1')).toBe(
    `curl https://hub.example.com/intake -H "Authorization: Bearer wardeon_agent_1" -d '{"service":"test","message":"It works"}'`,
  )
})

test('the settings an agent needs are one line each', () => {
  expect(agentSettings('https://hub.example.com', 'web-01', 'wardeon_agent_1')).toBe(
    'WARDEON_AGENT_HUB=https://hub.example.com\nWARDEON_AGENT_NAME=web-01\nWARDEON_AGENT_KEY=wardeon_agent_1\n',
  )
})
