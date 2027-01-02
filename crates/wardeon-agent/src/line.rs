// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Turning one log line into an event.

use wardeon_core::Event;

/// Fills `event` from one log line.
pub fn build(event: &mut Event, host: &str, path: &str, line: &[u8], cut: bool) {
    event.reset(now_nanos(), "file");
    event.set_message_bytes(line);
    if cut {
        event.add_lost(1);
    }
    event.push_field("log.file.path", path);
    event.push_field(wardeon_core::ecs::HOST_NAME, host);
}

pub(crate) fn now_nanos() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use wardeon_core::Limits;

    /// As in the journal: the address after such a byte is what matters.
    #[test]
    fn a_byte_that_is_no_text_does_not_hide_the_line() {
        let mut e = Event::new(0, "", Limits::DEFAULT);
        let line = b"login of \xff failed from 203.0.113.7";
        build(&mut e, "web-01", "/var/log/app.log", line, false);
        assert_eq!(e.message(), "login of \u{fffd} failed from 203.0.113.7");
        assert_eq!(e.lost(), 1);
        build(&mut e, "web-01", "/var/log/app.log", b"fine", true);
        assert_eq!((e.message(), e.lost()), ("fine", 1));
    }
}
