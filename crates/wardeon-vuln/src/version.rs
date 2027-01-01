// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Which of two versions is later, as `dpkg` and `rpm` say it.
//!
//! Each has rules of its own, which every one of its packages is numbered by:
//! `1.0~rc1` comes before `1.0` for both, `1.0a` after `1.0` for one and
//! `1.0.1` after `1.0a` for the other. A version that is compared in any other
//! way hides a vulnerability or makes one up.

use std::cmp::Ordering;

use crate::Kind;

/// Whether version `a` comes before, is or comes after `b`.
#[must_use]
pub fn compare(kind: Kind, a: &str, b: &str) -> Ordering {
    let ((ae, a), (be, b)) = (epoch(a), epoch(b));
    ae.cmp(&be).then_with(|| match kind {
        Kind::Deb => {
            let ((av, ar), (bv, br)) = (revision(a), revision(b));
            deb(av, bv).then_with(|| deb(ar, br))
        }
        Kind::Rpm => {
            let ((av, ar), (bv, br)) = (revision(a), revision(b));
            // One that says no release means any.
            let release = || {
                if ar.is_empty() || br.is_empty() {
                    Ordering::Equal
                } else {
                    rpm(ar, br)
                }
            };
            rpm(av, bv).then_with(release)
        }
    })
}

/// The number before the colon, which outweighs all else, and the rest.
fn epoch(version: &str) -> (u32, &[u8]) {
    let (epoch, rest) = match version.split_once(':') {
        Some((e, rest)) => (e.trim_start_matches('0'), rest),
        None => ("", version),
    };
    (epoch.parse().unwrap_or(0), rest.as_bytes())
}

/// What whoever made the program calls the version, and what whoever packed
/// it calls theirs.
fn revision(version: &[u8]) -> (&[u8], &[u8]) {
    let dash = version.iter().rposition(|b| *b == b'-');
    let at = |i: usize| version.split_at_checked(i);
    match dash.and_then(at) {
        Some((v, r)) => (v, r.get(1..).unwrap_or_default()),
        None => (version, &[]),
    }
}

/// As many bytes from the start of `text` as `is` is true for, and the rest.
fn run(text: &[u8], is: impl Fn(&u8) -> bool) -> (&[u8], &[u8]) {
    let n = text.iter().take_while(|b| is(b)).count();
    text.split_at_checked(n).unwrap_or((text, &[]))
}

/// The order of two numbers of any length.
fn numbers(a: &[u8], b: &[u8]) -> Ordering {
    let (a, b) = (run(a, |b| *b == b'0').1, run(b, |b| *b == b'0').1);
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

/// Policy 5.6.12 of Debian: text and numbers in turn, where `~` comes before
/// even the end, and letters before all else that is no number.
fn deb(mut a: &[u8], mut b: &[u8]) -> Ordering {
    let order = |b: Option<&u8>| match b {
        Some(b'~') => -1,
        Some(b) if b.is_ascii_alphabetic() => i32::from(*b),
        Some(b) => i32::from(*b) + 256,
        None => 0,
    };
    while !a.is_empty() || !b.is_empty() {
        let text = |t: &u8| !t.is_ascii_digit();
        let ((at, ar), (bt, br)) = (run(a, text), run(b, text));
        for i in 0..at.len().max(bt.len()) {
            match order(at.get(i)).cmp(&order(bt.get(i))) {
                Ordering::Equal => {}
                other => return other,
            }
        }
        let ((an, ar), (bn, br)) = (run(ar, u8::is_ascii_digit), run(br, u8::is_ascii_digit));
        match numbers(an, bn) {
            Ordering::Equal => (a, b) = (ar, br),
            other => return other,
        }
    }
    Ordering::Equal
}

/// `rpmvercmp`: runs of letters and of digits in turn, and what is between
/// them only parts them. `~` comes before the end and `^` after it, but
/// before anything else.
fn rpm(mut a: &[u8], mut b: &[u8]) -> Ordering {
    loop {
        let parts = |b: &u8| !(b.is_ascii_alphanumeric() || matches!(b, b'~' | b'^'));
        (a, b) = (run(a, parts).1, run(b, parts).1);
        match (a.first(), b.first()) {
            (Some(b'~'), Some(b'~')) | (Some(b'^'), Some(b'^')) => {
                (a, b) = (
                    a.get(1..).unwrap_or_default(),
                    b.get(1..).unwrap_or_default(),
                );
                continue;
            }
            (Some(b'~'), _) => return Ordering::Less,
            (_, Some(b'~')) => return Ordering::Greater,
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(b'^'), _) => return Ordering::Less,
            (_, Some(b'^')) => return Ordering::Greater,
            (Some(x), Some(y)) => {
                let (number, other) = (x.is_ascii_digit(), y.is_ascii_digit());
                if number != other {
                    // A number is later than a word.
                    return number.cmp(&other);
                }
                let same = |b: &u8| {
                    if number {
                        b.is_ascii_digit()
                    } else {
                        b.is_ascii_alphabetic()
                    }
                };
                let ((ap, ar), (bp, br)) = (run(a, same), run(b, same));
                let order = if number { numbers(ap, bp) } else { ap.cmp(bp) };
                if order != Ordering::Equal {
                    return order;
                }
                (a, b) = (ar, br);
            }
        }
    }
}

/// The release that a version of an rpm was made for, where a system keeps
/// several side by side: `el9_6` for Red Hat's 9.6 and `150600` for 15.6 of
/// SUSE. What is fixed in one of them says nothing of a higher version in the
/// next, which may have been made before.
pub(crate) fn stream(version: &str) -> Option<&str> {
    let (_, release) = version.rsplit_once('-')?;
    let digits = |s: &str| s.bytes().take_while(u8::is_ascii_digit).count();
    if let Some(at) = release.find(".el") {
        let of = release.get(at + 1..)?;
        let major = 2 + digits(of.get(2..)?);
        let minor = digits(of.get(major..)?.strip_prefix('_')?);
        return (major > 2 && minor > 0).then(|| of.get(..major + 1 + minor))?;
    }
    let of = digits(release);
    (of >= 6).then(|| release.get(..of))?
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(kind: Kind, a: &str, sign: char, b: &str) {
        let want = match sign {
            '<' => Ordering::Less,
            '>' => Ordering::Greater,
            _ => Ordering::Equal,
        };
        assert_eq!(compare(kind, a, b), want, "{a} {sign} {b}");
        assert_eq!(compare(kind, b, a), want.reverse(), "{b} and {a}");
    }

    /// Those of `dpkg`'s own tests, and some of packages there are.
    #[test]
    fn it_says_what_dpkg_says() {
        for (a, sign, b) in [
            ("0", '=', "0"),
            ("0:0", '=', "0"),
            ("0:0-0", '=', "0"),
            ("1:0", '>', "0"),
            ("0:1", '<', "1:0"),
            ("1", '=', "1-0"),
            ("0.1", '=', "0.01"),
            ("1.0~", '<', "1.0"),
            ("1.0~~", '<', "1.0~"),
            ("1.0~~a", '<', "1.0~"),
            ("1.0~rc1", '<', "1.0"),
            ("1.0a", '>', "1.0"),
            ("1.0a", '<', "1.0+"),
            ("1.0-1", '<', "1.0-1+b1"),
            ("1.0-1", '<', "1.0-1.1"),
            ("1.0-9", '<', "1.0-10"),
            ("1-2-3", '>', "1-2"),
            ("2.1-1", '>', "2.1~rc3-9"),
            ("1:9.2p1-2+deb12u2", '<', "1:9.2p1-2+deb12u3"),
            ("1:9.2p1-2+deb12u10", '>', "1:9.2p1-2+deb12u9"),
            ("5.6.1+really5.4.5-1", '>', "5.6.1-1"),
            ("3.0.2-0ubuntu1.18", '>', "3.0.2-0ubuntu1.9"),
            ("1.2-3ubuntu1.1", '<', "1.2-3ubuntu1.1+esm1"),
            (
                "99999999999999999999999999",
                '<',
                "100000000000000000000000000",
            ),
            ("7.6p2-4", '>', "7.6-0"),
            ("1.18.36:5.4-20", '>', "1.0"),
        ] {
            check(Kind::Deb, a, sign, b);
        }
    }

    /// Those of `rpm`'s own tests, and some of packages there are.
    #[test]
    fn it_says_what_rpm_says() {
        for (a, sign, b) in [
            ("1.0", '=', "1.0"),
            ("1.0", '<', "2.0"),
            ("2.0.1", '=', "2.0.1"),
            ("2.0", '<', "2.0.1"),
            ("2.0.1a", '>', "2.0.1"),
            ("5.5p1", '<', "5.5p2"),
            ("5.5p10", '>', "5.5p1"),
            ("10xyz", '<', "10.1xyz"),
            ("xyz10", '<', "xyz10.1"),
            ("xyz.4", '<', "8"),
            ("xyz.4", '<', "2"),
            ("5.5p2", '<', "5.6p1"),
            ("6.0.rc1", '>', "6.0"),
            ("10b2", '>', "10a1"),
            ("1.0aa", '>', "1.0a"),
            ("10.0001", '=', "10.1"),
            ("10.0001", '<', "10.0039"),
            ("4.999.9", '<', "5.0"),
            ("20101121", '<', "20101122"),
            ("2_0", '=', "2.0"),
            ("a", '=', "a+"),
            ("1.0~rc1", '<', "1.0"),
            ("1.0~rc1", '<', "1.0~rc2"),
            ("1.0~rc1~git123", '<', "1.0~rc1"),
            ("1.0^", '>', "1.0"),
            ("1.0^git1", '<', "1.0^git2"),
            ("1.0^git1", '<', "1.01"),
            ("1.0^20160101", '<', "1.0.1"),
            ("1.0^20160102", '>', "1.0^20160101^git1"),
            ("1.0~rc1^git1", '>', "1.0~rc1"),
            ("1.0^git1~pre", '<', "1.0^git1"),
            ("0:1.0-1.el9", '=', "1.0-1.el9"),
            ("1:1.0-1.el9", '>', "2.0-1.el9"),
            ("3.0.7-27.el9", '<', "1:3.0.7-27.el9_4"),
            ("3.26.0-19.el8_9", '>', "3.26.0-18.el8_8"),
            ("5.14.0-427.13.1.el9_4", '<', "5.14.0-427.16.1.el9_4"),
            ("5.14.0-503.el9", '>', "5.14.0-427.16.1.el9_4"),
            ("1.2-3", '=', "1.2"),
        ] {
            check(Kind::Rpm, a, sign, b);
        }
    }

    #[test]
    fn whatever_it_is_given_has_an_order_both_ways() {
        let bits = ["", "0", "1", "a", "~", "^", "-", ":", ".", "+", "é", "00"];
        let mut all = Vec::new();
        for a in bits {
            for b in bits {
                for c in bits {
                    all.push(format!("{a}{b}{c}"));
                }
            }
        }
        for kind in [Kind::Deb, Kind::Rpm] {
            for a in all.iter().step_by(7) {
                for b in &all {
                    assert_eq!(compare(kind, a, b), compare(kind, b, a).reverse());
                }
            }
        }
    }

    #[test]
    fn the_release_a_version_is_for() {
        for (version, want) in [
            ("0:5.14.0-570.42.2.el9_6", Some("el9_6")),
            ("4.18.0-553.16.1.el8_10.cloud.0.1", Some("el8_10")),
            ("2:9.18.29-14.el9_8.12", Some("el9_8")),
            ("4.18.0-372.9.1.el8", None),
            ("1:18.19.0-1.module+el8.9.0+1", None),
            ("6.4.0-150600.23.14.2", Some("150600")),
            ("128.3.0-112.228.1", None),
            ("1.0.5-1.1", None),
            ("1.0.el9_6", None),
            ("1-2.el_6", None),
            ("1-2.el9_", None),
            ("1-", None),
            ("", None),
        ] {
            assert_eq!(stream(version), want, "{version}");
        }
    }
}
