// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

import { expect, test } from 'bun:test'
import { qrCode } from './qr'

const drawn = (text: string) => qrCode(text).map((row) => row.map((dark) => (dark ? '#' : '.')).join(''))

// What the npm package qrcode 1.5 draws for the same text, which the jsQR
// decoder reads back.
test('a small code is drawn as others draw it', () => {
  expect(drawn('Wardeon')).toEqual([
    '#######....#..#######',
    '#.....#.#####.#.....#',
    '#.###.#..#.#..#.###.#',
    '#.###.#..####.#.###.#',
    '#.###.#.#.#.#.#.###.#',
    '#.....#..#..#.#.....#',
    '#######.#.#.#.#######',
    '.........#.##........',
    '#.#.#.#....#....#..#.',
    '.#.....#......##.#.##',
    '#.######.##.#...#####',
    '##...#..#.#...###...#',
    '.#.##.#..##.#.##.#.##',
    '........####.#.###...',
    '#######....#.####..##',
    '#.....#....###..#...#',
    '#.###.#.##.#.###...##',
    '#.###.#.......###..#.',
    '#.###.#.##..#..##.#.#',
    '#.....#..##...#....#.',
    '#######.###.#.###..##',
  ])
})

test('so are larger ones, with a version of their own and blocks of two sizes', () => {
  const link = 'otpauth://totp/Wardeon:gembit?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Wardeon'
  for (const [text, size, hash] of [
    [link, 37, '05cd1f1b763acad024082c2c97735dcc7b19fdf5cf8e7af31faff17eba251b06'],
    ['x'.repeat(214), 61, '3955bc68f9b3f815fb17dbd5ebb7919b57644238f437dc088df7921b8315b8e1'],
    ['é'.repeat(250), 85, 'b40e9f2f6fda587b3ddcce78cc969fd1f7ad68ea1c60584e38618b3d646edc54'],
    ['x'.repeat(666), 97, '444723e60be059247a82da701388ba25443dcef5b36cfe0cca9d51b8da23b3b8'],
  ] as const) {
    const rows = drawn(text)
    expect(rows.length).toBe(size)
    expect(new Bun.CryptoHasher('sha256').update(rows.join('\n')).digest('hex')).toBe(hash)
  }
})

test('the link of the longest name an account can have fits', () => {
  // 128 bytes, each of which may take three in a link.
  const link = `otpauth://totp/Wardeon:${'%2B'.repeat(128)}?secret=${'A'.repeat(32)}&issuer=Wardeon`
  expect(qrCode(link).length).toBeLessThanOrEqual(97)
  expect(() => qrCode('x'.repeat(667))).toThrow(RangeError)
})
