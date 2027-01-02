// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Times as people and programs write them. Everywhere else a time is in
//! nanoseconds since 1970.

use std::fmt;

const SECOND: i64 = 1_000_000_000;

/// An ISO 8601 time with a zone, such as `2026-12-29T12:00:01.5+07:00`, in
/// nanoseconds since the Unix epoch.
#[must_use]
pub fn parse(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    let num = |from: usize, len: usize| -> Option<i64> {
        let part = s.get(from..from + len)?;
        part.bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| part.parse().ok())
            .flatten()
    };
    if b.get(4) != Some(&b'-') || b.get(7) != Some(&b'-') || b.get(10) != Some(&b'T') {
        return None;
    }
    let (year, month, day) = (num(0, 4)?, num(5, 2)?, num(8, 2)?);
    let (hour, minute, second) = (num(11, 2)?, num(14, 2)?, num(17, 2)?);
    let mut rest = s.get(19..)?;
    let mut nanos = 0;
    if let Some(r) = rest.strip_prefix('.') {
        let digits = r.bytes().take_while(u8::is_ascii_digit).count();
        let mut scale = 100_000_000;
        for d in r.bytes().take(digits.min(9)) {
            nanos += i64::from(d - b'0') * scale;
            scale /= 10;
        }
        rest = r.get(digits..)?;
    }
    let offset = match rest.as_bytes().first()? {
        b'Z' => 0,
        sign @ (b'+' | b'-') => {
            let at = s.len() - rest.len() + 1;
            let colon = usize::from(rest.as_bytes().get(3) == Some(&b':'));
            let secs = num(at, 2)? * 3600 + num(at + 2 + colon, 2)? * 60;
            if *sign == b'-' { -secs } else { secs }
        }
        _ => return None,
    };
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || minute > 59 {
        return None;
    }
    let secs =
        days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second - offset;
    secs.checked_mul(SECOND)?.checked_add(nanos)
}

/// Days since 1970-01-01, by Howard Hinnant's algorithm.
#[must_use]
pub fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * ((m + 9) % 12) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Nanoseconds since 1970 as a date and a time of day.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct Civil {
    pub year: i64,
    pub month: i64,
    pub day: i64,
    pub hour: i64,
    pub minute: i64,
    pub second: i64,
}

impl Civil {
    /// The time `nanos` since 1970, in UTC.
    #[must_use]
    pub fn of(nanos: i64) -> Civil {
        let secs = nanos.div_euclid(SECOND);
        let (days, s) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
        // Years that begin in March, so that a leap day is the last of its
        // year, in eras of 400 (Howard Hinnant's civil_from_days).
        let z = days + 719_468;
        let (era, day) = (z.div_euclid(146_097), z.rem_euclid(146_097));
        let year = (day - day / 1460 + day / 36_524 - day / 146_096) / 365;
        let day = day - (365 * year + year / 4 - year / 100);
        let m = (5 * day + 2) / 153;
        let month = if m < 10 { m + 3 } else { m - 9 };
        Civil {
            year: era * 400 + year + i64::from(month <= 2),
            month,
            day: day - (153 * m + 2) / 5 + 1,
            hour: s / 3600,
            minute: s / 60 % 60,
            second: s % 60,
        }
    }
}

/// Nanoseconds since 1970, shown as `2026-12-29T14:03:07Z`.
#[derive(Clone, Copy, Debug)]
pub struct Time(pub i64);

impl fmt::Display for Time {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let t = Civil::of(self.0);
        write!(f, "{:04}-{:02}-{:02}", t.year, t.month, t.day)?;
        write!(f, "T{:02}:{:02}:{:02}Z", t.hour, t.minute, t.second)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso_times_convert() {
        for (s, want) in [
            ("1970-01-01T00:00:00Z", Some(0)),
            ("2000-02-29T12:00:00Z", Some(951_825_600)),
            ("2026-12-29T00:00:00-0330", Some(1_798_515_000)),
            ("2026-13-29T00:00:00Z", None),
            ("2026-12-29 00:00:00Z", None),
            ("2026-12-29T00:00:00", None),
        ] {
            assert_eq!(parse(s), want.map(|s| s * 1_000_000_000), "{s}");
        }
    }

    #[test]
    fn a_time_is_written_as_a_date() {
        for (secs, date) in [
            (0, "1970-01-01T00:00:00Z"),
            (951_782_399, "2000-02-28T23:59:59Z"),
            (951_782_400, "2000-02-29T00:00:00Z"),
            (951_868_800, "2000-03-01T00:00:00Z"),
            (1_830_297_599, "2027-12-31T23:59:59Z"),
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
