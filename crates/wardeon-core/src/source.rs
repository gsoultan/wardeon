// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The sources only Wardeon's own programs give their events.
//!
//! Anybody on a host may write a line to its log under any name. Whoever
//! reads such a line gives it a source that is [`allowed`].

/// What the hub records about itself: who signed in, who added an agent.
pub const HUB: &str = "wardeon.hub";
/// What an agent finds when it checks the files of its host.
pub const INTEGRITY: &str = "wardeon.integrity";
/// What changed in the inventory of a host: packages, ports and accounts.
pub const INVENTORY: &str = "wardeon.inventory";
/// What is known to be wrong with what is installed on a host, which the hub
/// finds.
pub const VULNERABILITY: &str = "wardeon.vulnerability";
/// Whether a host is set up worse or better than before, which the hub finds.
pub const CONFIGURATION: &str = "wardeon.configuration";
/// A line a device sent over the network. What is in the line says which
/// program wrote it.
pub const SYSLOG: &str = "syslog";
/// What Linux's audit service tells, once its records are together.
pub const AUDIT: &str = "auditd";
/// What Docker does on a host, which a helper of the agent asks it.
pub const DOCKER: &str = "wardeon.docker";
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

/// The source for a program that calls itself `name`, which it chose: any
/// but one of Wardeon's own.
#[must_use]
pub fn allowed(name: &str) -> &str {
    if is_ours(name) { FORGED } else { name }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_is_ours_however_it_is_written() {
        for s in [
            HUB,
            INTEGRITY,
            INVENTORY,
            VULNERABILITY,
            CONFIGURATION,
            DOCKER,
            "Wardeon.HUB",
            "wardeon.",
        ] {
            assert!(is_ours(s), "{s}");
            assert_eq!(allowed(s), FORGED);
        }
        for s in [FORGED, "wardeon", "wardeon-hub", "wardeon-agent", "", "é"] {
            assert!(!is_ours(s), "{s}");
            assert_eq!(allowed(s), s);
        }
    }
}
