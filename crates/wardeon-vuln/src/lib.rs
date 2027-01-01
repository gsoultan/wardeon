// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Which versions of a package have a known vulnerability.
//!
//! The [list](List) is a file for each system, made once a day from what
//! Debian, Ubuntu, Red Hat and others publish, and one file that says what
//! each vulnerability is (ADR 0022). Both are [tables](Table) that are read
//! from disk a piece at a time, so the hub never holds one in memory.

#![forbid(unsafe_code)]

mod about;
mod cve;
mod index;
mod kernel;
mod list;
mod matching;
mod system;
mod table;
mod version;

pub use about::{About, Known, Level};
pub use cve::Cve;
pub use index::{ABOUT, INDEX, Index, MAX_INDEX_BYTES, MAX_LIST_BYTES};
pub use list::{Fix, List, MAX_FIXES, Rows};
pub use matching::{Affected, Fixed, Group, Installed, MAX_MATCHES, Match, find, is_listed};
pub use system::{Kind, Names, System};
pub use table::{MAX_VALUE_BYTES, Table, Writer};
pub use version::compare;
