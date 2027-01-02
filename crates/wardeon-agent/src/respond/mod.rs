// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Acting on this host when the hub asks for it (ADR 0024).
//!
//! The hub can ask for four things and no others: that an address is blocked,
//! a process stopped, an account locked, or the host cut off from the
//! network. Which of them it may have is a setting that only who looks after
//! the host can change, and by default that is none. What is done ends by
//! itself.
//!
//! On Linux the agent has no right to do any of it. It passes what the hub
//! asks for to a helper that systemd starts for each request, as root. The
//! helper believes the agent as little as anybody: it reads the same setting
//! and looks itself whether what it is asked for makes sense. On Windows the
//! agent does it itself, for it has to be the system to read the logs (ADR
//! 0026).

mod allowed;
mod helper;
#[cfg(unix)]
pub mod linux;
mod standing;
mod talk;
mod teller;
#[cfg(windows)]
pub mod windows;

pub use allowed::{Allowed, Network};
pub use helper::{Helper, Host, Rules};
pub use standing::{Stand, Way};
pub use talk::{Answer, Ask, MAX_LINE_BYTES, What};
pub use teller::{Asks, leave, run};

/// What can be asked for, numbered as in `ActionKind`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Kind {
    /// Nothing comes from an address any more, and nothing goes there.
    Block = 1,
    /// A process is ended.
    Stop,
    /// Nobody can sign in to an account.
    Lock,
    /// The host reaches the hub and nobody else.
    Isolate,
}

impl Kind {
    /// All there are.
    pub const ALL: [Kind; 4] = [Kind::Block, Kind::Stop, Kind::Lock, Kind::Isolate];

    /// What it is called in the settings and between agent and helper.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Kind::Block => "block",
            Kind::Stop => "stop",
            Kind::Lock => "lock",
            Kind::Isolate => "isolate",
        }
    }

    /// The one that is called `word`.
    #[must_use]
    pub fn of(word: &str) -> Option<Kind> {
        Kind::ALL.into_iter().find(|k| k.word() == word)
    }
}
