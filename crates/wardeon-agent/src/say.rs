// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What the agent says to whoever runs it.

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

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

/// Nanoseconds since 1970 as `2026-12-29T14:03:07Z`.
pub struct Time(pub i64);

impl fmt::Display for Time {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let secs = self.0.div_euclid(1_000_000_000);
        let (days, s) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
        // Counted from 1 March of the year 0, so that a leap day is the
        // last of its year.
        let z = days + 719_468;
        let (era, day) = (z.div_euclid(146_097), z.rem_euclid(146_097));
        let year = (day - day / 1460 + day / 36_524 - day / 146_096) / 365;
        let day = day - (365 * year + year / 4 - year / 100);
        let m = (5 * day + 2) / 153;
        let day = day - (153 * m + 2) / 5 + 1;
        let month = if m < 10 { m + 3 } else { m - 9 };
        let year = era * 400 + year + i64::from(month <= 2);
        let (h, min, s) = (s / 3600, s / 60 % 60, s % 60);
        write!(f, "{year:04}-{month:02}-{day:02}T{h:02}:{min:02}:{s:02}Z")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_time_is_written_as_a_date() {
        for (secs, date) in [
            (0, "1970-01-01T00:00:00Z"),
            (951_782_399, "2000-02-28T23:59:59Z"),
            (951_782_400, "2000-02-29T00:00:00Z"),
            (951_868_800, "2000-03-01T00:00:00Z"),
            (1_798_552_987, "2026-12-29T14:03:07Z"),
            (4_107_542_400, "2100-03-01T00:00:00Z"),
            (-1, "1969-12-31T23:59:59Z"),
        ] {
            assert_eq!(Time(secs * 1_000_000_000).to_string(), date);
        }
        // Whatever a file says, no panic.
        let _ = (Time(i64::MIN).to_string(), Time(i64::MAX).to_string());
    }
}
