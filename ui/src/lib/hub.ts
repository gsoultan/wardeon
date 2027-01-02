// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// The console's one Connect client. Calls go to the hub on the console's own
// origin with the HttpOnly session cookie, in the binary protobuf format:
// smaller on the wire and cheaper for the hub to decode than JSON.

import { Code, ConnectError, createClient } from '@connectrpc/connect'
import { createConnectTransport } from '@connectrpc/connect-web'
import { AccessService, AgentService } from '../gen/wardeon/v1/access_pb'
import { CloudService } from '../gen/wardeon/v1/cloud_pb'
import { ComplianceService } from '../gen/wardeon/v1/compliance_pb'
import { ConfigurationService } from '../gen/wardeon/v1/configuration_pb'
import { DashboardService } from '../gen/wardeon/v1/dashboard_pb'
import { DetectionService } from '../gen/wardeon/v1/detection_pb'
import { DeviceService } from '../gen/wardeon/v1/device_pb'
import { ExceptionService } from '../gen/wardeon/v1/exception_pb'
import { HubService } from '../gen/wardeon/v1/hub_pb'
import { InventoryService } from '../gen/wardeon/v1/inventory_pb'
import { NotificationService } from '../gen/wardeon/v1/notify_pb'
import { PlaybookService } from '../gen/wardeon/v1/playbook_pb'
import { ReportService } from '../gen/wardeon/v1/report_pb'
import { ResponseService } from '../gen/wardeon/v1/response_pb'
import { RiskService } from '../gen/wardeon/v1/risk_pb'
import { RuleService } from '../gen/wardeon/v1/rule_pb'
import { ThreatService } from '../gen/wardeon/v1/threat_pb'
import { UpdateService } from '../gen/wardeon/v1/update_pb'
import { VulnerabilityService } from '../gen/wardeon/v1/vulnerability_pb'
import { ApiError } from './api'
import { sentence } from './format'

/** `fetch` that always sends the session cookie and only to this origin. */
function sameOrigin(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
  return globalThis.fetch(input, { ...init, credentials: 'same-origin' })
}
// The wrapper keeps every static of the real fetch (such as Bun's preconnect).
const sameOriginFetch: typeof globalThis.fetch = Object.assign(sameOrigin, globalThis.fetch)

const transport = createConnectTransport({
  baseUrl: '/',
  useBinaryFormat: true,
  fetch: sameOriginFetch,
})

export const access = createClient(AccessService, transport)
export const agents = createClient(AgentService, transport)
export const hub = createClient(HubService, transport)
export const clouds = createClient(CloudService, transport)
export const compliance = createClient(ComplianceService, transport)
export const configuration = createClient(ConfigurationService, transport)
export const dashboards = createClient(DashboardService, transport)
export const detection = createClient(DetectionService, transport)
export const devices = createClient(DeviceService, transport)
export const exceptions = createClient(ExceptionService, transport)
export const inventory = createClient(InventoryService, transport)
export const channels = createClient(NotificationService, transport)
export const playbooks = createClient(PlaybookService, transport)
export const reports = createClient(ReportService, transport)
export const responses = createClient(ResponseService, transport)
export const risk = createClient(RiskService, transport)
export const rules = createClient(RuleService, transport)
export const threats = createClient(ThreatService, transport)
export const updates = createClient(UpdateService, transport)
export const vulnerabilities = createClient(VulnerabilityService, transport)

/** A message fit for an analyst, never the raw code or server text. */
function messageFor(code: Code): string {
  switch (code) {
    case Code.Unauthenticated:
      return 'Your session has ended. Sign in again.'
    case Code.PermissionDenied:
      return 'Your role does not allow this.'
    case Code.Unavailable:
    case Code.Unknown:
      return 'The hub is unreachable. Check that it is running.'
    case Code.DeadlineExceeded:
      return 'The hub took too long to answer. Try again in a moment.'
    case Code.ResourceExhausted:
      return 'The hub is busy. Try again in a moment.'
    default:
      return 'The request could not be completed.'
  }
}

/**
 * Runs a hub call and turns any failure into an {@link ApiError}. `worded`
 * names the failures the hub explains to the person who asked, such as what
 * is wrong with a search; the text of any other is not for them.
 */
export async function call<T>(run: () => Promise<T>, worded: readonly Code[] = []): Promise<T> {
  try {
    return await run()
  } catch (err) {
    if (err instanceof ConnectError && err.code === Code.Canceled) throw err
    const { code, rawMessage } = ConnectError.from(err)
    if (worded.includes(code)) throw new ApiError(sentence(rawMessage))
    throw new ApiError(messageFor(code), code === Code.Unauthenticated)
  }
}
