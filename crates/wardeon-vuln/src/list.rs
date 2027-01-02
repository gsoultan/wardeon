// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What is known of one package: which vulnerabilities it has had, and in
//! which version each is gone.

use crate::Cve;
use crate::table::{bytes, number, put_bytes, put_number};

/// The most versions that a package has something fixed in.
pub const MAX_FIXES: usize = 60_000;

/// A version in which something is gone.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Fix<'a> {
    /// The first that does not have it.
    pub version: &'a str,
    /// The module of Red Hat it belongs to, such as `nodejs:18`, or `*` if it
    /// belongs to one and nobody says to which. Empty for all else.
    pub module: &'a str,
    /// Only who pays for it has it, as with Ubuntu Pro.
    pub paid: bool,
}

/// What is written of a package.
#[derive(Debug, Default)]
pub struct Rows<'a> {
    fixes: Vec<Fix<'a>>,
    rows: Vec<(Cve, usize)>,
}

impl<'a> Rows<'a> {
    /// Those of `all`, each with the version it is gone in, if it is in any.
    /// Nothing if it is more than a list takes.
    #[must_use]
    pub fn new(all: impl IntoIterator<Item = (Cve, Option<Fix<'a>>)>) -> Option<Rows<'a>> {
        let all: Vec<_> = all.into_iter().collect();
        let mut fixes: Vec<Fix<'a>> = all.iter().filter_map(|(_, f)| *f).collect();
        fixes.sort_unstable();
        fixes.dedup();
        let at = |f: Option<Fix<'a>>| match f {
            Some(f) => fixes.binary_search(&f).map_or(0, |i| i + 1),
            None => 0,
        };
        let mut rows: Vec<(Cve, usize)> = all.iter().map(|(c, f)| (*c, at(*f))).collect();
        rows.sort_unstable();
        rows.dedup();
        (fixes.len() <= MAX_FIXES).then_some(Rows { fixes, rows })
    }

    /// As a list has it.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut to = Vec::new();
        put_number(self.fixes.len() as u64, &mut to);
        for f in &self.fixes {
            put_bytes(f.version.as_bytes(), &mut to);
            put_bytes(f.module.as_bytes(), &mut to);
            to.push(u8::from(f.paid));
        }
        let mut last = 0;
        for (cve, fix) in &self.rows {
            // One after the other they differ by little.
            put_number(u64::from(cve.number() - last), &mut to);
            put_number(*fix as u64, &mut to);
            last = cve.number();
        }
        to
    }
}

/// What a list says of a package.
#[derive(Debug)]
pub struct List<'a> {
    /// The versions it has something fixed in.
    pub fixes: Vec<Fix<'a>>,
    rows: &'a [u8],
}

impl<'a> List<'a> {
    /// Reads what [`Rows::encode`] wrote.
    #[must_use]
    pub fn decode(mut from: &'a [u8]) -> Option<List<'a>> {
        let n = usize::try_from(number(&mut from)?).ok()?;
        if n > MAX_FIXES {
            return None;
        }
        let text = |from: &mut &'a [u8]| std::str::from_utf8(bytes(from)?).ok();
        // Room is made as they come: it may say more than there are.
        let mut fixes = Vec::new();
        for _ in 0..n {
            let (version, module) = (text(&mut from)?, text(&mut from)?);
            let (paid, rest) = from.split_first()?;
            from = rest;
            fixes.push(Fix {
                version,
                module,
                paid: *paid != 0,
            });
        }
        Some(List { fixes, rows: from })
    }

    /// Each vulnerability in their order, and which of [`fixes`](Self::fixes)
    /// it is gone in. One that is gone in several comes once for each: those of
    /// several modules, and of several releases that are kept side by side.
    pub fn rows(&self) -> impl Iterator<Item = (Cve, Option<usize>)> + use<'a> {
        let (mut left, mut last) = (self.rows, 0u32);
        std::iter::from_fn(move || {
            let (more, fix) = (number(&mut left)?, number(&mut left)?);
            last = last.checked_add(u32::try_from(more).ok()?)?;
            Some((Cve::of(last), usize::try_from(fix).ok()?.checked_sub(1)))
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn it_reads_as_it_was_written() {
        let cve = |n: &str| n.parse::<Cve>().unwrap();
        let fix = |version, module, paid| {
            Some(Fix {
                version,
                module,
                paid,
            })
        };
        let all = [
            (cve("CVE-2026-1234567"), None),
            (cve("CVE-2021-44228"), fix("2.15-1", "", false)),
            (cve("CVE-2024-0001"), fix("18.2-1", "nodejs:18", false)),
            (cve("CVE-2024-0001"), fix("20.1-1", "nodejs:20", false)),
            (cve("CVE-2024-0002"), fix("2.15-1", "", false)),
            (cve("CVE-2024-0002"), fix("2.15-1", "", false)),
            (cve("CVE-2024-0003"), fix("2.15-1+esm1", "", true)),
        ];
        let bytes = Rows::new(all).unwrap().encode();
        let list = List::decode(&bytes).unwrap();
        assert_eq!(list.fixes.len(), 4);
        let got: Vec<_> = list
            .rows()
            .map(|(c, f)| (c, f.and_then(|i| list.fixes.get(i)).copied()))
            .collect();
        let mut want = all.to_vec();
        want.sort();
        want.dedup();
        assert_eq!(got, want);

        assert!(List::decode(&Rows::new([]).unwrap().encode()).is_some());
        for cut in 0..bytes.len() {
            if let Some(l) = bytes.get(..cut).and_then(List::decode) {
                assert!(l.rows().count() <= want.len());
            }
        }
        assert!(List::decode(&[0xff, 0xff, 0xff, 0xff, 0x0f]).is_none());
    }
}
