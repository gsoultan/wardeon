// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The agent's readers and checks, as a library so `tests/alloc.rs` can count what
//! they allocate. The binary in `main.rs` wires them to the hub.

#![forbid(unsafe_code)]

pub mod container_logs;
pub mod container_setup;
#[cfg(unix)]
pub mod containers;
pub mod integrity;
pub mod inventory;
pub mod journal;
pub mod line;
pub mod os;
pub mod registry;
pub mod respond;
pub mod say;
pub mod tail;
pub mod update;
pub mod watch;
