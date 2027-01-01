// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { expect, test } from 'bun:test'
import { codeProblem, eitherProblem, grouped, recoveryFile, recoveryProblem } from './factor'

test('a code is 6 digits, however it is spaced', () => {
  for (const ok of ['123456', '123 456', ' 000000 ']) expect(codeProblem(ok)).toBeUndefined()
  for (const bad of ['', '12345', '1234567', 'abcdef', '１２３４５６']) expect(codeProblem(bad)).toBeString()
})

test('a recovery code is told from a mistake before the hub counts it as one', () => {
  for (const ok of ['abcde-fghjk-mnpqr', 'ABCDE FGHJK 23456', 'abcdefghjkmnpqr']) {
    expect(recoveryProblem(ok)).toBeUndefined()
    expect(eitherProblem(ok)).toBeUndefined()
  }
  for (const bad of ['', '123456', 'abcde-fghjk', 'abcde-fghjk-mnpqr-s']) expect(recoveryProblem(bad)).toBeString()
  expect(eitherProblem('123456')).toBeUndefined()
  expect(eitherProblem('1234')).toBeString()
})

test('a key is shown in groups of four', () => {
  expect(grouped('GEZDGNBVGY3TQOJQ')).toBe('GEZD GNBV GY3T QOJQ')
})

test('a file of recovery codes says what they are for', () => {
  const text = recoveryFile('gembit', 'siem.example.com', ['aaaaa-bbbbb-ccccc', 'ddddd-eeeee-fffff'])
  expect(text).toStartWith('Recovery codes of gembit for Wardeon at siem.example.com\n')
  expect(text).toEndWith('\n\naaaaa-bbbbb-ccccc\nddddd-eeeee-fffff\n')
})
