// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The agent's readers, as a library so `tests/alloc.rs` can count what
//! they allocate. The binary in `main.rs` wires them to the hub.

#![forbid(unsafe_code)]

pub mod journal;
pub mod line;
pub mod tail;
pub mod watch;
