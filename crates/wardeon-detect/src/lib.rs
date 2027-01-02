// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Detection for Wardeon: Sigma rules, compiled.
//!
//! [`sigma`] reads rules, [`engine`] matches all of them against an event in
//! one pass, and [`decode`] names what is in a log line so there is
//! something to match. See ADR 0004.

#![forbid(unsafe_code)]

pub mod builtin;
pub mod correlate;
pub mod decode;
pub mod engine;
pub mod network;
pub mod pattern;
pub mod ruleset;
pub mod sigma;
mod windows;
pub mod yaml;

pub use wardeon_core::json;
