// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The sources only Wardeon's own programs give their events.
//!
//! Anybody on a host may write a line to its log under any name. Whoever
//! reads such a line asks [`is_ours`], and gives one that says it is
//! Wardeon's the source [`FORGED`] instead.

/// What the hub records about itself: who signed in, who added an agent.
pub const HUB: &str = "wardeon.hub";
/// What an agent finds when it checks the files of its host.
pub const INTEGRITY: &str = "wardeon.integrity";
/// A log line that says it is from one of these.
pub const FORGED: &str = "not-wardeon";

/// Whether `source` is one only Wardeon may use, whatever its capitals:
/// rules do not mind them either.
#[must_use]
pub fn is_ours(source: &str) -> bool {
    const OURS: &[u8] = b"wardeon.";
    let start = source.as_bytes().get(..OURS.len());
    start.is_some_and(|s| s.eq_ignore_ascii_case(OURS))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_is_ours_however_it_is_written() {
        for s in [HUB, INTEGRITY, "Wardeon.HUB", "wardeon."] {
            assert!(is_ours(s), "{s}");
        }
        for s in [FORGED, "wardeon", "wardeon-hub", "wardeon-agent", "", "é"] {
            assert!(!is_ours(s), "{s}");
        }
    }
}
