// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What the agent asks of Windows and the standard library does not offer.
//!
//! This is the one library of Wardeon with `unsafe` in it (ADR 0014): a
//! function of the system takes pointers and lengths that Rust cannot check.
//! Each such call is here, small, next to why it is right, and behind a
//! function that cannot be used wrongly. What is found is only handed on:
//! what it means is for the agent to say, in code that has no `unsafe`.
//!
//! Empty on other systems.

#![cfg(windows)]
#![allow(unsafe_code)]
#![deny(clippy::undocumented_unsafe_blocks)]

pub mod console;
pub mod control;
pub mod eventlog;
pub mod file;
pub mod registry;
pub mod service;
pub mod watch;
mod wide;

use std::io;

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::core::BOOL;

/// The error of a call that says with `ok` whether it worked.
fn check(ok: BOOL) -> io::Result<()> {
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// A handle that is closed when it is dropped.
struct Owned(HANDLE);

// SAFETY: a handle is a number that every thread of the process may use, and
// the calls made with those kept here may be made from any thread.
unsafe impl Send for Owned {}
// SAFETY: as above.
unsafe impl Sync for Owned {}

impl Drop for Owned {
    fn drop(&mut self) {
        // SAFETY: it is open and ours, and nobody uses it after this.
        unsafe { CloseHandle(self.0) };
    }
}
