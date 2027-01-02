// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What acts on a host with Windows (ADR 0026).
//!
//! The agent runs as the system itself, which it has to be to read the
//! Security log, so there is no helper with more rights to pass anything to.
//! What the kernel drops stays so when the agent ends, but nothing in Windows
//! ends it in time: the agent does that.

mod account;
mod process;
mod wall;

use wardeon_windows::firewall;

use super::Kind;
use super::helper::{Host, Rules};
use super::standing::Stand;
use crate::inventory::{Around, around};
use crate::say;

/// This host.
#[derive(Clone, Copy, Debug)]
pub struct Windows;

impl Host for Windows {
    fn lacks(&self, _: Kind) -> Option<&'static str> {
        None
    }

    fn around(&self) -> Around {
        around().unwrap_or_else(|e| {
            say!("cannot see who is around this host: {e}");
            Around::default()
        })
    }

    fn wall(&self, all: &[Stand], rules: &Rules, now: i64) -> Result<(), String> {
        let all = wall::filters(all, rules, &self.around(), now);
        firewall::replace(&all).map_err(|e| format!("Windows does not take it: {e}"))
    }

    fn stop(&self, pid: u32, started: i64, name: &str) -> Result<(), String> {
        process::stop(pid, started, name)
    }

    fn may_lock(&self, name: &str) -> Result<(String, String), String> {
        account::may_lock(name)
    }

    fn lock(&self, name: &str) -> Result<(), String> {
        account::lock(name)
    }

    fn open(&self, name: &str, was: &str) -> Result<(), String> {
        account::open(name, was)
    }
}
