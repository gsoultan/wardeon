// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Turning one log line into an event.

use wardeon_core::Event;

/// Fills `event` from one log line.
pub fn build(event: &mut Event, host: &str, path: &str, line: &[u8], cut: bool) {
    event.reset(now_nanos(), "file");
    // A line that is not UTF-8 keeps its valid start and counts the rest
    // as lost, rather than being dropped or copied to repair it.
    let (text, bad) = match std::str::from_utf8(line) {
        Ok(s) => (s, false),
        Err(e) => (
            std::str::from_utf8(line.get(..e.valid_up_to()).unwrap_or_default()).unwrap_or(""),
            true,
        ),
    };
    event.set_message(text);
    if cut || bad {
        event.add_lost(1);
    }
    event.push_field("log.file.path", path);
    event.push_field(wardeon_core::ecs::HOST_NAME, host);
}

fn now_nanos() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}
