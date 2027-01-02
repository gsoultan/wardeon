// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The number of a vulnerability.

use std::fmt;
use std::str::FromStr;

/// The first year of which there are any.
const FIRST: u32 = 1999;
/// How many bits the number within a year takes.
const BITS: u32 = 24;

/// A number such as CVE-2024-3094. Later ones are greater.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Cve(u32);

impl Cve {
    /// What [`number`](Self::number) gave.
    #[must_use]
    pub fn of(number: u32) -> Cve {
        Cve(number)
    }

    /// The same as a number.
    #[must_use]
    pub fn number(self) -> u32 {
        self.0
    }

    /// The year in its name.
    #[must_use]
    pub fn year(self) -> u32 {
        FIRST + (self.0 >> BITS)
    }
}

impl FromStr for Cve {
    type Err = ();

    fn from_str(text: &str) -> Result<Cve, ()> {
        let rest = text.strip_prefix("CVE-").ok_or(())?;
        let (year, number) = rest.split_once('-').ok_or(())?;
        let digits = |t: &str| t.len() >= 4 && t.bytes().all(|b| b.is_ascii_digit());
        // `00001234` is another name of 1234, and of two names one is wrong.
        let plain = number.len() == 4 || !number.starts_with('0');
        if year.len() != 4 || !digits(year) || !digits(number) || !plain {
            return Err(());
        }
        let year = year.parse::<u32>().map_err(|_| ())?;
        let year = year.checked_sub(FIRST).filter(|y| *y < 1 << (32 - BITS));
        let number = number.parse::<u32>().ok().filter(|n| *n < 1 << BITS);
        Ok(Cve(year.ok_or(())? << BITS | number.ok_or(())?))
    }
}

impl fmt::Display for Cve {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CVE-{}-{:04}", self.year(), self.0 & ((1 << BITS) - 1))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn it_reads_as_it_is_written() {
        let all = [
            "CVE-1999-0001",
            "CVE-2014-0160",
            "CVE-2021-44228",
            "CVE-2024-3094",
            "CVE-2026-1234567",
            "CVE-2254-9999999",
        ];
        for name in all {
            let cve: Cve = name.parse().unwrap();
            assert_eq!(cve.to_string(), name);
            assert_eq!(Cve::of(cve.number()), cve);
        }
        let mut sorted = all.map(|n| n.parse::<Cve>().unwrap());
        sorted.sort();
        assert_eq!(sorted.map(|c| c.to_string()), all);
    }

    #[test]
    fn what_is_no_such_name_is_none() {
        for bad in [
            "",
            "CVE-",
            "CVE-2024",
            "CVE-2024-",
            "CVE-2024-123",
            "CVE-2024-01234",
            "CVE-1998-0001",
            "CVE-2255-0001",
            "CVE-2024-16777216",
            "CVE-2024-99999999999999",
            "CVE-2024-12x4",
            "CVE-02024-1234",
            "cve-2024-1234",
            "GHSA-2024-1234",
            "UBUNTU-CVE-2024-1234",
            " CVE-2024-1234",
        ] {
            assert_eq!(bad.parse::<Cve>(), Err(()), "{bad}");
        }
    }
}
