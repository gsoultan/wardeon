// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { expect, test } from 'bun:test'
import { Turns } from './turns'

const never = new AbortController().signal

test('at most so many run at a time, in the order they came', async () => {
  const turns = new Turns(2)
  const begun: number[] = []
  const ends: (() => void)[] = []
  const all = [0, 1, 2, 3].map((n) => turns.run(never, () => new Promise<void>((end) => { begun.push(n); ends[n] = end })))
  await Bun.sleep(0)
  expect(begun).toEqual([0, 1])
  ends[1]?.()
  await all[1]
  await Bun.sleep(0)
  expect(begun).toEqual([0, 1, 2])
  ends[0]?.()
  ends[2]?.()
  await Bun.sleep(0)
  ends[3]?.()
  await Promise.all(all)
  expect(begun).toEqual([0, 1, 2, 3])
})

test('one that fails makes room, and one that is given up never begins', async () => {
  const turns = new Turns(1)
  const gone = new AbortController()
  let end = () => {}
  const first = turns.run(never, () => new Promise<void>((_, fail) => { end = () => fail(new Error('no')) }))
  let ran = false
  const second = turns.run(gone.signal, async () => { ran = true })
  const third = turns.run(never, async () => 3)
  gone.abort()
  await expect(second).rejects.toThrow()
  end()
  await expect(first).rejects.toThrow('no')
  expect(await third).toBe(3)
  expect(ran).toBe(false)
  await expect(turns.run(gone.signal, async () => 4)).rejects.toThrow()
  expect(await turns.run(never, async () => 5)).toBe(5)
})
