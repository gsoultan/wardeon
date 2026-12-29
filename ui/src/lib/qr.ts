// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// QR codes (ISO/IEC 18004) for the one thing the console shows as one: the
// link that gives an app its second factor. So this has bytes only, error
// correction of level M only, and versions 1 to 20, which is up to 666 bytes.
// It is drawn here, because the link holds a secret no other site may see.

/** For each version from 1: error-correction bytes of a block, and blocks. */
const BLOCKS: readonly (readonly [number, number])[] = [
  [10, 1], [16, 1], [26, 1], [18, 2], [24, 2], [16, 4], [18, 4], [22, 4], [22, 5], [26, 5],
  [30, 5], [22, 8], [22, 9], [24, 9], [24, 10], [28, 10], [28, 11], [26, 13], [26, 14], [26, 16],
]

const MASKS: readonly ((x: number, y: number) => boolean)[] = [
  (x, y) => (x + y) % 2 === 0,
  (_, y) => y % 2 === 0,
  (x) => x % 3 === 0,
  (x, y) => (x + y) % 3 === 0,
  (x, y) => (Math.floor(x / 3) + Math.floor(y / 2)) % 2 === 0,
  (x, y) => ((x * y) % 2) + ((x * y) % 3) === 0,
  (x, y) => (((x * y) % 2) + ((x * y) % 3)) % 2 === 0,
  (x, y) => (((x + y) % 2) + ((x * y) % 3)) % 2 === 0,
]

/** Rows of modules: true is dark. */
export type Matrix = readonly (readonly boolean[])[]

/** The QR code of `text`, without the empty margin of 4 modules it needs. */
export function qrCode(text: string): Matrix {
  const data = new TextEncoder().encode(text)
  const version = BLOCKS.findIndex((_, i) => data.length <= capacity(i + 1)) + 1
  if (version === 0) throw new RangeError('this is too long for a QR code')
  const base = new Canvas(version)
  base.fill(codewords(data, version))
  let best: Canvas | undefined
  let least = Infinity
  for (let mask = 0; mask < MASKS.length; mask++) {
    const tried = base.masked(mask)
    const penalty = tried.penalty()
    if (penalty < least) [best, least] = [tried, penalty]
  }
  return (best ?? base).dark
}

/** Modules for data and error correction, before any other than those. */
function rawBits(version: number): number {
  const align = version === 1 ? 0 : Math.floor(version / 7) + 2
  let bits = (16 * version + 128) * version + 64
  if (align > 0) bits -= (25 * align - 10) * align - 55
  return version >= 7 ? bits - 36 : bits
}

const dataBytes = (version: number): number => {
  const [ecc, blocks] = BLOCKS[version - 1] ?? [0, 0]
  return Math.floor(rawBits(version) / 8) - ecc * blocks
}

/** Bytes of text that fit, after the mode and the length. */
const capacity = (version: number): number => dataBytes(version) - (version < 10 ? 2 : 3)

/** The bytes of a code: data and error correction, block by block mixed. */
function codewords(data: Uint8Array, version: number): Uint8Array {
  const bytes: number[] = []
  let [held, count] = [0, 0]
  const put = (value: number, bits: number) => {
    for (let i = bits - 1; i >= 0; i--) {
      held = (held << 1) | ((value >> i) & 1)
      if (++count % 8 === 0) {
        bytes.push(held)
        held = 0
      }
    }
  }
  put(0b0100, 4)
  put(data.length, version < 10 ? 8 : 16)
  for (const b of data) put(b, 8)
  put(0, 4)
  for (let pad = 0xec; bytes.length < dataBytes(version); pad ^= 0xec ^ 0x11) bytes.push(pad)

  const [ecc, blocks] = BLOCKS[version - 1] ?? [0, 1]
  const all = Math.floor(rawBits(version) / 8)
  // The later blocks have one byte of data more where it does not divide.
  const short = blocks - (all % blocks)
  const size = Math.floor(all / blocks) - ecc
  const divisor = generator(ecc)
  const parts: { data: number[]; ecc: number[] }[] = []
  for (let i = 0, at = 0; i < blocks; i++) {
    const part = bytes.slice(at, (at += size + (i < short ? 0 : 1)))
    parts.push({ data: part, ecc: remainder(part, divisor) })
  }
  const out: number[] = []
  for (let i = 0; i <= size; i++) for (const p of parts) if (i < p.data.length) out.push(p.data[i] ?? 0)
  for (let i = 0; i < ecc; i++) for (const p of parts) out.push(p.ecc[i] ?? 0)
  return Uint8Array.from(out)
}

/** The product in GF(2^8) modulo 0x11D. */
function times(a: number, b: number): number {
  let out = 0
  for (let i = 7; i >= 0; i--) {
    out = (out << 1) ^ ((out >> 7) * 0x11d)
    out ^= ((b >> i) & 1) * a
  }
  return out
}

/** The Reed-Solomon generator of this degree, without its leading 1. */
function generator(degree: number): number[] {
  const out = Array<number>(degree).fill(0)
  out[degree - 1] = 1
  for (let i = 0, root = 1; i < degree; i++, root = times(root, 2)) {
    for (let j = 0; j < degree; j++) out[j] = times(out[j] ?? 0, root) ^ (out[j + 1] ?? 0)
  }
  return out
}

function remainder(data: readonly number[], divisor: readonly number[]): number[] {
  const out = divisor.map(() => 0)
  for (const b of data) {
    const factor = b ^ (out.shift() ?? 0)
    out.push(0)
    divisor.forEach((d, i) => (out[i] = (out[i] ?? 0) ^ times(d, factor)))
  }
  return out
}

/** `value` followed by its remainder of so many bits by `divisor`. */
function withCheck(value: number, bits: number, divisor: number): number {
  let rest = value
  for (let i = 0; i < bits; i++) rest = (rest << 1) ^ ((rest >> (bits - 1)) * divisor)
  return (value << bits) | rest
}

class Canvas {
  readonly size: number
  readonly dark: boolean[][]
  /** Modules that are not data, which no mask changes. */
  private readonly fixed: boolean[][]

  constructor(private readonly version: number) {
    this.size = version * 4 + 17
    const empty = () => Array.from({ length: this.size }, () => Array<boolean>(this.size).fill(false))
    ;[this.dark, this.fixed] = [empty(), empty()]
    this.drawPatterns()
  }

  private set(x: number, y: number, dark: boolean) {
    const [row, fixed] = [this.dark[y], this.fixed[y]]
    if (row === undefined || fixed === undefined || x < 0 || x >= this.size) return
    row[x] = dark
    fixed[x] = true
  }

  /** A square of rings around a centre, of which some are light. */
  private rings(cx: number, cy: number, radius: number, light: readonly number[]) {
    for (let dy = -radius; dy <= radius; dy++) {
      for (let dx = -radius; dx <= radius; dx++) {
        this.set(cx + dx, cy + dy, !light.includes(Math.max(Math.abs(dx), Math.abs(dy))))
      }
    }
  }

  private drawPatterns() {
    const last = this.size - 1
    for (let i = 0; i < this.size; i++) {
      this.set(6, i, i % 2 === 0)
      this.set(i, 6, i % 2 === 0)
    }
    for (const [x, y] of [[3, 3], [last - 3, 3], [3, last - 3]] as const) this.rings(x, y, 4, [2, 4])
    const at = this.alignment()
    for (const x of at) {
      for (const y of at) {
        const corner = (x === 6 && y === 6) || (x === 6 && y === last - 6) || (x === last - 6 && y === 6)
        if (!corner) this.rings(x, y, 2, [1])
      }
    }
    this.drawFormat(0)
    if (this.version >= 7) {
      const bits = withCheck(this.version, 12, 0x1f25)
      for (let i = 0; i < 18; i++) {
        const [a, b, dark] = [this.size - 11 + (i % 3), Math.floor(i / 3), ((bits >> i) & 1) === 1]
        this.set(a, b, dark)
        this.set(b, a, dark)
      }
    }
  }

  /** Where the centres of the alignment patterns are, on both axes. */
  private alignment(): number[] {
    if (this.version === 1) return []
    const count = Math.floor(this.version / 7) + 2
    const step = Math.ceil((this.version * 4 + 4) / (count * 2 - 2)) * 2
    return [6, ...Array.from({ length: count - 1 }, (_, i) => this.size - 7 - step * (count - 2 - i))]
  }

  /** The level, which is 0 for M, and the mask, twice. */
  private drawFormat(mask: number) {
    const bits = withCheck(mask, 10, 0x537) ^ 0x5412
    const bit = (i: number) => ((bits >> i) & 1) === 1
    for (let i = 0; i < 15; i++) {
      const down = i < 6 ? i : i < 8 ? i + 1 : this.size - 15 + i
      const along = i < 8 ? this.size - 1 - i : i === 8 ? 7 : 14 - i
      this.set(8, down, bit(i))
      this.set(along, 8, bit(i))
    }
    this.set(8, this.size - 8, true)
  }

  /** Puts the bits in, two columns at a time, up and down in turn. */
  fill(bytes: Uint8Array) {
    let at = 0
    for (let right = this.size - 1; right > 0; right -= 2) {
      // The column of the timing pattern is skipped.
      if (right === 6) right = 5
      const up = ((right + 1) & 2) === 0
      for (let i = 0; i < this.size; i++) {
        const y = up ? this.size - 1 - i : i
        for (const x of [right, right - 1]) {
          const row = this.dark[y]
          if (row === undefined || this.fixed[y]?.[x] === true || at >= bytes.length * 8) continue
          row[x] = (((bytes[at >> 3] ?? 0) >> (7 - (at & 7))) & 1) === 1
          at++
        }
      }
    }
  }

  masked(mask: number): Canvas {
    const out = new Canvas(this.version)
    const flip = MASKS[mask]
    this.dark.forEach((row, y) =>
      row.forEach((dark, x) => {
        const to = out.dark[y]
        if (to && this.fixed[y]?.[x] !== true) to[x] = dark !== flip?.(x, y)
      }),
    )
    out.drawFormat(mask)
    return out
  }

  /** How hard this is to read, by the standard's four rules. */
  penalty(): number {
    const columns = this.dark.map((_, x) => this.dark.map((row) => row[x] === true))
    let total = 0
    for (const lines of [this.dark, columns]) {
      for (const line of lines) {
        const text = line.map((d) => (d ? '1' : '0')).join('')
        for (const run of text.match(/0{5,}|1{5,}/g) ?? []) total += run.length - 2
        // What looks like a corner, with a light side.
        total += 40 * (count(text, /(?=10111010000)/g) + count(text, /(?=00001011101)/g))
      }
    }
    let dark = 0
    this.dark.forEach((row, y) =>
      row.forEach((d, x) => {
        if (d) dark++
        const below = this.dark[y + 1]
        if (below && x > 0 && row[x - 1] === d && below[x] === d && below[x - 1] === d) total += 3
      }),
    )
    return total + 10 * Math.floor(Math.abs((dark * 100) / this.size ** 2 - 50) / 5)
  }
}

function count(text: string, what: RegExp): number {
  return text.match(what)?.length ?? 0
}
