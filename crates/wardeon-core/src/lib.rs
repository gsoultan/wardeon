// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The event model every part of Wardeon shares.
//!
//! An [`Event`] is one record from a monitored host, a network device or
//! Gateon: a time, where it came from, a message and named fields. Field
//! names follow the Elastic Common Schema ([`ecs`]) so Sigma rules and
//! existing detection content match without per-source rewrites.
//!
//! Everything in an event comes from a machine an attacker may control, so
//! every part of it has a ceiling ([`Limits`]). Input over a ceiling is cut,
//! never stored whole, and the event counts what it lost, so an analyst can
//! see that a record was shortened rather than read it as complete.

#![forbid(unsafe_code)]

pub mod audit;
pub mod ecs;
mod event;
pub mod json;
pub mod service;
mod severity;
pub mod source;
pub mod time;
pub mod windows;
pub mod winlog;
pub mod wire;

pub use event::{Event, Limits, Push};
pub use severity::Severity;

/// This build's version, such as `0.1.0`. `WARDEON_VERSION` replaces it when
/// a package is built only to be updated to in a test.
pub const VERSION: &str = match option_env!("WARDEON_VERSION") {
    Some(v) => v,
    None => env!("CARGO_PKG_VERSION"),
};
