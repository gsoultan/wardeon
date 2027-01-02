// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// Accounts in clouds: what the form of one holds, what the hub is asked for,
// and how the console words one.

import { create } from '@bufbuild/protobuf'
import { CloudAccountSchema, type CloudAccount, type CloudAccountStatus } from '../gen/wardeon/v1/cloud_pb'
import { nameProblem } from './agents'

/** The hub's own limits. */
export const MAX_ACCOUNTS = 20
export const MAX_KEY = 128
export const MAX_BUCKET = 63
export const MAX_REGION = 32
export const MAX_PREFIX = 512

/** What the form holds. */
export interface Values {
  name: string
  keyId: string
  secret: string
  bucket: string
  region: string
  prefix: string
  cloudtrail: boolean
  guardduty: boolean
}

/** The form for `a`, or for a new one. */
export function valuesOf(a: CloudAccount | undefined): Values {
  const aws = a?.aws
  return {
    name: a?.name ?? '',
    keyId: aws?.accessKeyId ?? '',
    secret: '',
    bucket: aws?.bucket ?? '',
    region: aws?.region ?? '',
    prefix: aws?.prefix ?? '',
    cloudtrail: aws?.cloudtrail ?? true,
    guardduty: aws?.guardduty ?? false,
  }
}

/** Whether the hub has the secret of the key in the form. */
export function isKept(v: Pick<Values, 'keyId'>, before: CloudAccount | undefined): boolean {
  return before?.aws !== undefined && before.aws.accessKeyId === v.keyId.trim()
}

/** What is wrong with the form, by field; the hub says what else is. */
export function problems(v: Values, before: CloudAccount | undefined): Partial<Record<keyof Values, string>> {
  const p: Partial<Record<keyof Values, string>> = {}
  const name = v.name.trim()
  const wrong = name === '' ? 'Type a name for it.' : nameProblem(name)
  if (wrong !== undefined) p.name = wrong
  if (v.keyId.trim() === '') p.keyId = 'Type the ID of the access key.'
  if (v.secret.trim() === '' && !isKept(v, before)) p.secret = before ? 'This is another key, so type its secret.' : 'Type the secret of the access key.'
  if (!/^[a-z0-9.-]{3,63}$/.test(v.bucket.trim())) p.bucket = v.bucket.trim() === '' ? 'Type the name of the bucket.' : 'It is the name alone: 3 to 63 small letters, digits, dots and dashes.'
  if (!/^[a-z0-9]+(-[a-z0-9]+)+$/.test(v.region.trim())) p.region = 'It is written like eu-west-1.'
  if (!v.cloudtrail && !v.guardduty) p.guardduty = 'Choose CloudTrail, GuardDuty or both.'
  return p
}

/** What the hub is asked to keep. */
export function accountOf(v: Values, id: bigint, enabled: boolean): CloudAccount {
  return create(CloudAccountSchema, {
    id,
    name: v.name.trim(),
    enabled,
    aws: {
      accessKeyId: v.keyId.trim(),
      secretAccessKey: v.secret.trim(),
      bucket: v.bucket.trim(),
      region: v.region.trim(),
      prefix: v.prefix.trim(),
      cloudtrail: v.cloudtrail,
      guardduty: v.guardduty,
    },
  })
}

/**
 * The policy a user in AWS needs for this, and no more than that. GuardDuty
 * always encrypts what it exports with a key in KMS, which then is used for
 * nothing but files in S3.
 */
export function policyFor(v: Pick<Values, 'bucket' | 'region' | 'guardduty'>): string {
  const name = v.bucket.trim() || 'BUCKET'
  const region = v.region.trim() || 'REGION'
  const allow = (action: string, what: string) => ({ Effect: 'Allow', Action: action, Resource: `arn:aws:${what}` })
  const statements: object[] = [allow('s3:ListBucket', `s3:::${name}`), allow('s3:GetObject', `s3:::${name}/*`)]
  if (v.guardduty) statements.push({ ...allow('kms:Decrypt', `kms:${region}:*:key/*`), Condition: { StringEquals: { 'kms:ViaService': `s3.${region}.amazonaws.com` } } })
  return JSON.stringify({ Version: '2012-10-17', Statement: statements }, null, 2)
}

export function state(s: Pick<CloudAccountStatus, 'account' | 'problem' | 'isReading' | 'readUnixNanos'>): { label: string; color: string } {
  if (!s.account?.enabled) return { label: 'off', color: 'gray' }
  if (s.isReading) return { label: 'reading', color: 'blue' }
  if (s.problem !== '') return { label: 'failing', color: 'red' }
  return s.readUnixNanos === 0n ? { label: 'waiting', color: 'blue' } : { label: 'on', color: 'teal' }
}

/** What is read, and from where. */
export function sourceOf(a: CloudAccount | undefined): string {
  const aws = a?.aws
  if (aws === undefined) return 'This version of the console does not know this cloud.'
  const logs = [aws.cloudtrail && 'CloudTrail', aws.guardduty && 'GuardDuty'].filter((l) => l !== false)
  const folder = aws.prefix === '' ? '' : `, in the folder ${aws.prefix}`
  return `AWS: ${logs.join(' and ')} from the bucket ${aws.bucket} in ${aws.region}${folder}.`
}
