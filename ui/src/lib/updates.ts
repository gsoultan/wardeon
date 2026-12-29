// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// How the console words what the hub says of its updates.

import { UpdateOutcome, UpdateStage, type GetUpdatesResponse, type LastUpdate } from '../gen/wardeon/v1/update_pb'

/** What the hub is doing about its own update, or `undefined` if nothing. */
export function doing(stage: UpdateStage): string | undefined {
  switch (stage) {
    case UpdateStage.CHECKING:
      return 'Looking for a new version…'
    case UpdateStage.FETCHING:
      return 'Fetching the new version…'
    case UpdateStage.INSTALLING:
      return 'Installing the new version. The hub starts again in a moment, and you sign in again then.'
    default:
      return undefined
  }
}

/** Whether something is under way that is worth watching closely. */
export function isMoving(u: GetUpdatesResponse | undefined): boolean {
  return u !== undefined && (doing(u.stage) !== undefined || (u.agents?.underWay ?? 0) > 0)
}

/** How the last update of the hub ended. */
export function ended(last: LastUpdate): { label: string; color: string; text: string } {
  const from = last.from === '' ? 'another version' : last.from
  const to = last.to === '' ? 'another version' : last.to
  switch (last.outcome) {
    case UpdateOutcome.DONE:
      return { label: 'done', color: 'teal', text: `From ${from} to ${to}.` }
    case UpdateOutcome.UNDONE:
      return { label: 'undone', color: 'orange', text: `${to} was put back to ${from}: ${last.why}.` }
    case UpdateOutcome.BROKEN:
      return { label: 'failed', color: 'red', text: `${to} did not work, and ${from} could not be put back. Install a package by hand. ${last.why}.` }
    default:
      return { label: 'refused', color: 'red', text: `Nothing was changed: ${last.why}.` }
  }
}
