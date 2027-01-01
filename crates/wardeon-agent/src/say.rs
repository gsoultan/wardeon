// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What the agent says to whoever runs it.

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use wardeon_core::time::Time;

/// Says something in the journal, in the agent's log on Windows, or to the
/// person who runs it by hand. Takes what `format!` does.
#[macro_export]
macro_rules! say {
    ($($what:tt)*) => { $crate::say::line(format_args!($($what)*)) };
}

/// See [`say!`](crate::say!).
pub fn line(what: fmt::Arguments<'_>) {
    if cfg!(windows) {
        // Nobody else writes down when that was.
        let now = SystemTime::now().duration_since(UNIX_EPOCH);
        let now = now.map_or(0, |t| i64::try_from(t.as_nanos()).unwrap_or(i64::MAX));
        eprintln!("{} {what}", Time(now));
    } else {
        eprintln!("wardeon-agent: {what}");
    }
}
