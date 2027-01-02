// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! How Wardeon replaces itself (ADR 0012).
//!
//! A [`Release`] is a short text that names the files of one version with
//! their hashes, and a signature of that text. The keys that may sign are
//! compiled into the program, so it does not matter where the text and the
//! files come from: a mirror, a hub or GitHub can hold them back, and can
//! change nothing.
//!
//! The hub and the agent run without the right to change their own program,
//! and that stays so. They fetch a release, check it and put it in a folder
//! ([`ask`]); a small service that runs as root and has no network checks it
//! again, installs it, and puts the old one back if the new one does not stay
//! up ([`install`]). What came of it is in a [`Report`]. On Windows the agent
//! has every right there is, and starts that by itself (ADR 0014).

#![forbid(unsafe_code)]

mod ask;
pub mod command;
#[cfg(unix)]
mod dpkg;
#[cfg(windows)]
mod exe;
mod install;
mod release;
mod report;
pub mod signing;
#[cfg(any(test, feature = "testing"))]
pub mod testing;

pub use ask::{Signed, ask, empty};
#[cfg(unix)]
pub use dpkg::Dpkg as Host;
#[cfg(windows)]
pub use exe::{Exe as Host, tidy};
pub use install::{Job, System, install, undo};
pub use release::{
    ENDING, File, Keys, MAX_FILE_BYTES, MAX_RELEASE_BYTES, RELEASE, Release, SIGNATURE, Version,
    arch, hex, unhex,
};
pub use report::{Outcome, Report};
