// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { describe, expect, test } from 'bun:test'
import { accountOf, isKept, policyFor, problems, sourceOf, state, valuesOf } from './clouds'

const aws = { ...valuesOf(undefined), name: ' acme ', keyId: ' AKIA1 ', secret: ' s/e+c= ', bucket: ' my-trail ', region: ' eu-west-1 ', prefix: '' }

describe('the form', () => {
  test('asks the hub for what was typed', () => {
    expect(accountOf(aws, 0n, true)).toMatchObject({ id: 0n, name: 'acme', enabled: true, aws: { accessKeyId: 'AKIA1', secretAccessKey: 's/e+c=', bucket: 'my-trail', region: 'eu-west-1', prefix: '', cloudtrail: true, guardduty: false } })
  })
  test('gives back what it was given, and never a secret', () => {
    const before = accountOf({ ...aws, prefix: 'logs', guardduty: true }, 7n, false)
    expect(valuesOf(before)).toEqual({ name: 'acme', keyId: 'AKIA1', secret: '', bucket: 'my-trail', region: 'eu-west-1', prefix: 'logs', cloudtrail: true, guardduty: true })
  })
  test('says what is missing', () => {
    expect(problems(aws, undefined)).toEqual({})
    expect(Object.keys(problems(valuesOf(undefined), undefined))).toEqual(['name', 'keyId', 'secret', 'bucket', 'region'])
    expect(Object.keys(problems({ ...aws, name: 'Acme production' }, undefined))).toEqual(['name'])
    expect(Object.keys(problems({ ...aws, bucket: 's3://my-trail/', region: 'Ireland', cloudtrail: false }, undefined))).toEqual(['bucket', 'region', 'guardduty'])
  })
  test('keeps the secret of a key that stays, and wants that of another', () => {
    const before = accountOf(aws, 7n, true)
    expect(problems({ ...aws, secret: '' }, before)).toEqual({})
    expect(isKept({ keyId: 'AKIA2' }, before)).toBe(false)
    expect(problems({ ...aws, keyId: 'AKIA2', secret: '' }, before).secret).toBeDefined()
  })
  test('writes a policy for this bucket and nothing else', () => {
    const policy = JSON.parse(policyFor(aws)) as { Statement: { Action: string; Resource: string }[] }
    expect(policy.Statement.map((s) => [s.Action, s.Resource])).toEqual([['s3:ListBucket', 'arn:aws:s3:::my-trail'], ['s3:GetObject', 'arn:aws:s3:::my-trail/*']])
    expect(policyFor({ ...aws, bucket: '' })).toContain('arn:aws:s3:::BUCKET/*')
  })
  test('lets what GuardDuty encrypts be read, through S3 alone', () => {
    const policy = JSON.parse(policyFor({ ...aws, guardduty: true })) as { Statement: object[] }
    expect(policy.Statement).toHaveLength(3)
    expect(policy.Statement[2]).toEqual({ Effect: 'Allow', Action: 'kms:Decrypt', Resource: 'arn:aws:kms:eu-west-1:*:key/*', Condition: { StringEquals: { 'kms:ViaService': 's3.eu-west-1.amazonaws.com' } } })
  })
})

describe('the words for an account', () => {
  const account = accountOf({ ...aws, guardduty: true, prefix: 'logs/a' }, 7n, true)
  const good = { account, problem: '', isReading: false, readUnixNanos: 1n }
  test('say how it is', () => {
    expect(state(good).label).toBe('on')
    expect(state({ ...good, isReading: true, problem: 'x' }).label).toBe('reading')
    expect(state({ ...good, problem: 'x' }).label).toBe('failing')
    expect(state({ ...good, readUnixNanos: 0n }).label).toBe('waiting')
    expect(state({ ...good, account: accountOf(aws, 7n, false), problem: 'x' }).label).toBe('off')
  })
  test('say what is read', () => {
    expect(sourceOf(account)).toBe('AWS: CloudTrail and GuardDuty from the bucket my-trail in eu-west-1, in the folder logs/a.')
    expect(sourceOf(accountOf(aws, 7n, true))).toBe('AWS: CloudTrail from the bucket my-trail in eu-west-1.')
  })
})
