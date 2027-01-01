// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// What the hub allows an agent to be called, how it does, and how it is told
// where the hub is and who it is.

import { AgentState } from '../gen/wardeon/v1/access_pb'

/** The longest name of an agent or an account. */
export const MAX_NAME = 128

export const STATE: Record<AgentState, { label: string; color: string }> = {
  [AgentState.UNSPECIFIED]: { label: 'unknown', color: 'gray' },
  [AgentState.NOT_SEEN]: { label: 'not seen', color: 'gray' },
  [AgentState.REPORTING]: { label: 'reporting', color: 'teal' },
  [AgentState.SILENT]: { label: 'silent', color: 'red' },
  [AgentState.QUIET]: { label: 'quiet', color: 'gray' },
}

/** What is wrong with a name, if anything; the hub checks it too. */
export function nameProblem(name: string): string | undefined {
  if (name === '') return 'Type the name of the host or program.'
  if (name.length > MAX_NAME || !/^[A-Za-z0-9._\-@:+]+$/.test(name)) return 'Use letters, digits and . _ - @ : + only.'
  return undefined
}

/** Whether only this very computer can open `origin`. */
export function isLoopback(origin: string): boolean {
  return /^https?:\/\/(localhost|127(\.\d+){3}|\[::1\])(:\d+)?$/.test(origin)
}

/** Where versions of Wardeon are published. */
export const RELEASES = 'https://github.com/gsoultan/wardeon/releases'

/**
 * The line that installs an agent of `version` on a Windows host. Nothing in it needs quoting, and
 * without an end of line it does not run before somebody has looked at it.
 */
export function windowsInstall(version: string, origin: string, name: string, key: string): string {
  const installer = `${RELEASES}/download/v${version}/wardeon-agent_${version}_amd64.msi`
  const settings = agentSettings(origin, name, key).trimEnd().replaceAll('\n', ' ')
  return `msiexec /i ${installer} /qb ${settings}`
}

/** The line that sends the hub at `origin` one event, as a program without an agent would. */
export function programLine(origin: string, key: string): string {
  return `curl ${origin}/intake -H "Authorization: Bearer ${key}" -d '{"service":"test","message":"It works"}'`
}

/** The lines that belong in an agent's settings file. */
export function agentSettings(origin: string, name: string, key: string): string {
  return `WARDEON_AGENT_HUB=${origin}\nWARDEON_AGENT_NAME=${name}\nWARDEON_AGENT_KEY=${key}\n`
}
