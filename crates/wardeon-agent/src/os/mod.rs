// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What is not the same on every system: how one file is told from another,
//! and how one takes another's place.

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

#[cfg(unix)]
pub use unix::*;
#[cfg(windows)]
pub use windows::*;

/// Which file something is, and how much is in it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Seen {
    /// The disk it is on.
    pub dev: u64,
    /// Its number there. Another file may get it once this one is gone.
    pub ino: u64,
    /// In bytes.
    pub len: u64,
}
