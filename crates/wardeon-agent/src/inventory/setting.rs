// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! How a setting of this host is told, whatever system it is.

use super::body::Body;

/// Its field number in `Inventory`.
const SETTINGS: u32 = 9;
/// The most of them that are told of one host.
const MAX_SETTINGS: usize = 2_000;
/// The most bytes of a value, a path or a name.
const MAX_TEXT: usize = 512;

/// One setting.
#[derive(Clone, Copy, Default)]
pub struct Setting<'a> {
    pub name: &'a str,
    pub value: &'a [u8],
    /// Where it is from. Empty if it is written down nowhere.
    pub file: &'a [u8],
    /// For whom it holds, if not for all.
    pub only: &'a [u8],
}

fn cut(text: &[u8]) -> &[u8] {
    text.get(..MAX_TEXT).unwrap_or(text)
}

impl Setting<'_> {
    pub fn tell(&self, to: &mut Body) {
        to.item(SETTINGS, MAX_SETTINGS, |i| {
            i.text(1, self.name.as_bytes());
            i.text(2, cut(self.value));
            i.text(3, cut(self.file));
            i.text(4, cut(self.only));
        });
    }
}

/// Tells that `name` is there and cannot be read, or that nobody knows, which
/// is neither good nor bad.
pub fn unread(name: &str, file: &[u8], to: &mut Body) {
    to.item(SETTINGS, MAX_SETTINGS, |i| {
        i.text(1, name.as_bytes());
        i.text(3, cut(file));
        i.number(5, 1);
    });
}
