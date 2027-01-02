// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! SipHash-2-4, fed a byte at a time. The one in the standard library may be
//! another with the next compiler, and what is in the file has to be found
//! then too. Keyed, so that nobody can choose names that push out others.

pub struct Hash {
    v: [u64; 4],
    /// The bytes that are not mixed in yet, and how many there were at all.
    tail: u64,
    len: u64,
}

impl Hash {
    pub fn new(key: &[u8; 16]) -> Hash {
        let all = u128::from_le_bytes(*key);
        #[allow(clippy::cast_possible_truncation, reason = "one half each")]
        let (k0, k1) = (all as u64, (all >> 64) as u64);
        Hash {
            v: [
                k0 ^ 0x736f_6d65_7073_6575,
                k1 ^ 0x646f_7261_6e64_6f6d,
                k0 ^ 0x6c79_6765_6e65_7261,
                k1 ^ 0x7465_6462_7974_6573,
            ],
            tail: 0,
            len: 0,
        }
    }

    fn round(&mut self) {
        let [mut a, mut b, mut c, mut d] = self.v;
        a = a.wrapping_add(b);
        b = b.rotate_left(13) ^ a;
        a = a.rotate_left(32);
        c = c.wrapping_add(d);
        d = d.rotate_left(16) ^ c;
        a = a.wrapping_add(d);
        d = d.rotate_left(21) ^ a;
        c = c.wrapping_add(b);
        b = b.rotate_left(17) ^ c;
        c = c.rotate_left(32);
        self.v = [a, b, c, d];
    }

    fn mix(&mut self, m: u64) {
        self.v[3] ^= m;
        self.round();
        self.round();
        self.v[0] ^= m;
    }

    pub fn byte(&mut self, b: u8) {
        self.tail |= u64::from(b) << (8 * (self.len % 8));
        self.len += 1;
        if self.len.is_multiple_of(8) {
            let m = std::mem::take(&mut self.tail);
            self.mix(m);
        }
    }

    /// A name, whatever its capitals.
    pub fn name(&mut self, text: &str) {
        for b in text.bytes() {
            self.byte(b.to_ascii_lowercase());
        }
    }

    /// The path of a program. Of a number in it only that there is one, as the
    /// next version of a program is no other program.
    pub fn path(&mut self, text: &str) {
        let mut digit = false;
        for b in text.bytes() {
            let was = std::mem::replace(&mut digit, b.is_ascii_digit());
            if !digit {
                self.byte(b.to_ascii_lowercase());
            } else if !was {
                self.byte(b'0');
            }
        }
    }

    /// Never 0, which stands for nothing.
    pub fn end(mut self) -> u64 {
        let m = self.tail | (self.len << 56);
        self.mix(m);
        self.v[2] ^= 0xff;
        for _ in 0..4 {
            self.round();
        }
        let [a, b, c, d] = self.v;
        (a ^ b ^ c ^ d).max(1)
    }
}
