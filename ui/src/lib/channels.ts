// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// Where alerts are sent: what the form holds, what the hub takes, and how the
// console words how a channel is doing.

import { create } from '@bufbuild/protobuf'
import { Severity } from '../gen/wardeon/v1/ingest_pb'
import { ChannelSchema, MailSecurity, type Channel, type ChannelStatus, type EmailChannel } from '../gen/wardeon/v1/notify_pb'

/** The hub's own limits. */
export const MAX_CHANNELS = 20
export const MAX_CHANNEL_NAME = 60
export const MAX_ADDRESSES = 20
export const MAX_SECRET = 256
export const MAX_URL = 2048

export type Kind = 'telegram' | 'email' | 'webhook'

export const KIND: Record<Kind, string> = { telegram: 'Telegram', email: 'Email', webhook: 'Webhook' }

/** What the form holds. Only what belongs to `kind` is sent. */
export interface Values {
  kind: Kind
  name: string
  minSeverity: Severity
  /** No alert at all: it is for reports. */
  onlyReports: boolean
  consoleUrl: string
  token: string
  chatId: string
  host: string
  port: string
  security: MailSecurity
  user: string
  password: string
  from: string
  /** Addresses, with commas between them. */
  to: string
  url: string
}

/** The port a mail server has for each kind of security. */
const PORT: Record<MailSecurity, string> = {
  [MailSecurity.UNSPECIFIED]: '',
  [MailSecurity.TLS]: '465',
  [MailSecurity.STARTTLS]: '587',
  [MailSecurity.NONE]: '25',
}

/** The port to show once `security` is chosen: one that was typed stays. */
export function portFor(security: MailSecurity, port: string): string {
  return port === '' || Object.values(PORT).includes(port) ? PORT[security] : port
}

/** The form for `channel`, or for a new one of a console opened at `origin`. */
export function valuesOf(channel: Channel | undefined, origin: string): Values {
  const v: Values = {
    kind: channel?.to.case ?? 'telegram',
    name: channel?.name ?? '',
    // No alert is less severe than low, whatever the channel says.
    minSeverity: channel ? Math.max(channel.minSeverity, Severity.LOW) : Severity.HIGH,
    onlyReports: channel?.onlyReports ?? false,
    consoleUrl: channel?.consoleUrl ?? origin,
    token: '',
    chatId: '',
    host: '',
    port: PORT[MailSecurity.STARTTLS],
    security: MailSecurity.STARTTLS,
    user: '',
    password: '',
    from: '',
    to: '',
    url: '',
  }
  if (channel?.to.case === 'telegram') v.chatId = channel.to.value.chatId
  if (channel?.to.case === 'email') {
    const { host, port, security, user, from, to } = channel.to.value
    Object.assign(v, { host, port: String(port), security, user, from, to: to.join(', ') })
  }
  return v
}

export function addresses(text: string): string[] {
  return text.split(/[\s,;]+/).filter((a) => a !== '')
}

/** What the hub is asked to store. A secret left empty stays as it is there. */
export function channelOf(v: Values, id: bigint, enabled: boolean): Channel {
  const signsIn = v.security !== MailSecurity.NONE
  return create(ChannelSchema, {
    id,
    enabled,
    name: v.name.trim(),
    minSeverity: v.minSeverity,
    onlyReports: v.onlyReports,
    consoleUrl: v.consoleUrl.trim(),
    to:
      v.kind === 'telegram' ? { case: 'telegram', value: { token: v.token.trim(), chatId: v.chatId.trim() } }
      : v.kind === 'webhook' ? { case: 'webhook', value: { url: v.url.trim() } }
      : {
          case: 'email',
          value: {
            host: v.host.trim(),
            port: Number(v.port),
            security: v.security,
            user: signsIn ? v.user.trim() : '',
            password: signsIn ? v.password : '',
            from: v.from.trim(),
            to: addresses(v.to),
          },
        },
  })
}

/**
 * What is missing from the form, by field; the hub says what is wrong with
 * the rest. `before` is the channel as it is, whose secrets may be left out.
 */
export function problems(v: Values, before: Channel | undefined): Partial<Record<keyof Values, string>> {
  const p: Partial<Record<keyof Values, string>> = {}
  if (v.name.trim() === '') p.name = 'Type a name for it.'
  if (v.kind === 'telegram') {
    if (v.token.trim() === '' && before === undefined) p.token = 'Paste the token that @BotFather gave.'
    if (v.chatId.trim() === '') p.chatId = 'Find the chat, or type its number.'
  } else if (v.kind === 'webhook') {
    if (v.url.trim() === '' && before === undefined) p.url = 'Type the address.'
  } else {
    if (v.host.trim() === '') p.host = 'Type the name of the mail server.'
    if (!/^[1-9]\d{0,4}$/.test(v.port) || Number(v.port) > 65_535) p.port = 'Up to 65535.'
    if (v.from.trim() === '') p.from = 'Type the address the mail comes from.'
    if (addresses(v.to).length === 0) p.to = 'Type at least one address.'
    if (v.security !== MailSecurity.NONE) {
      if (v.user.trim() === '' && v.password !== '') p.user = 'Type the name the password belongs to.'
      if (v.user.trim() !== '' && v.password === '' && !isSameMailbox(v, before)) {
        p.password = hasPassword(before) ? 'Type it again: the one there is belongs to another name or server.' : 'Type the password.'
      }
    }
  }
  return p
}

/** Whether the hub has a password for the mail server of this channel. */
export function hasPassword(channel: Channel | undefined): boolean {
  return channel?.to.case === 'email' && channel.to.value.user !== ''
}

/** Whether it is the one for this name on this server. */
function isSameMailbox(v: Values, before: Channel | undefined): boolean {
  return before?.to.case === 'email' && hasPassword(before) && isSameServer(v, before.to.value)
}

/** Whether what the form says of where alerts go differs from `before`, so that it wants a test. */
export function leadsElsewhere(v: Values, before: Channel): boolean {
  if (v.kind === 'telegram') return v.token !== '' || before.to.case !== 'telegram' || before.to.value.chatId !== v.chatId.trim()
  if (v.kind === 'webhook') return v.url.trim() !== ''
  if (before.to.case !== 'email') return true
  const b = before.to.value
  return v.password !== '' || !isSameServer(v, b) || b.from !== v.from.trim() || b.to.join() !== addresses(v.to).join()
}

function isSameServer(v: Values, b: EmailChannel): boolean {
  return b.host === v.host.trim() && String(b.port) === v.port && b.security === v.security && b.user === v.user.trim()
}

/** Where a channel leads, in a few words. */
export function whereTo(channel: Channel): string {
  switch (channel.to.case) {
    case 'telegram':
      return `Telegram, chat ${channel.to.value.chatId}`
    case 'email': {
      const [first = '', ...more] = channel.to.value.to
      return more.length === 0 ? `Email to ${first}` : `Email to ${first} and ${more.length} more`
    }
    case 'webhook':
      return `Webhook at ${channel.to.value.origin}`
    default:
      return 'Unknown'
  }
}

/** How a channel is doing. */
export function state(s: ChannelStatus): { label: string; color: string } {
  if (s.channel?.enabled !== true) return { label: 'off', color: 'gray' }
  if (s.problem !== '') return { label: 'failing', color: 'red' }
  return s.sentUnixNanos === 0n ? { label: 'ready', color: 'teal' } : { label: 'working', color: 'teal' }
}

/** Which alerts a channel gets. */
export function which(min: Severity): string {
  switch (min) {
    case Severity.CRITICAL:
      return 'critical only'
    case Severity.HIGH:
      return 'high and critical'
    case Severity.MEDIUM:
      return 'medium and above'
    default:
      return 'every alert'
  }
}

/** In how long the hub tries again, or `undefined` if it does not wait for that. */
export function nextTry(nanos: bigint, now = Date.now()): string | undefined {
  if (nanos === 0n) return undefined
  const s = Math.round((Number(nanos / 1_000_000n) - now) / 1000)
  if (s < 60) return 'It is tried again within a minute.'
  return `It is tried again in ${Math.ceil(s / 60)} minutes.`
}
