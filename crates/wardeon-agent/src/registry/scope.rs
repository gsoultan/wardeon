// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Which values of the registry are checked.

use std::cmp::Ordering;
use std::fmt;
use std::str::FromStr;

/// Keys, and which of their values: `HKLM\SOFTWARE\Microsoft\Windows
/// NT\CurrentVersion\Winlogon:Shell|Userinit`. Without names it is all there
/// are. A `*` in place of a key is any one, and `\**` at the end is the key
/// before it with all below it. Capitals make no difference.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pattern {
    /// The first is `HKLM` or `HKU`.
    parts: Vec<String>,
    below: bool,
    names: Vec<String>,
}

/// The values to check, and those to leave out.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Scope {
    /// What is checked.
    pub paths: Vec<Pattern>,
    /// What is not. Here a key without names stands for all below it too.
    pub skip: Vec<Pattern>,
}

/// What is looked at together, because it is heard of in the same way.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Area {
    /// The host's, without its services.
    Host,
    /// Its services and drivers. Some write to their own keys all the time.
    Services,
    /// What belongs to one of the people who use it, and is there while they
    /// are signed in.
    Users,
}

impl Area {
    /// All of them.
    pub const ALL: [Area; 3] = [Area::Host, Area::Services, Area::Users];

    /// The one that the key `key` is in.
    #[must_use]
    pub fn of(key: &str) -> Area {
        Area::of_parts(key.split('\\'))
    }

    fn of_parts<'a>(mut parts: impl Iterator<Item = &'a str>) -> Area {
        if parts.next().is_some_and(|p| same(p, "HKU")) {
            return match parts.next() {
                Some(who) if is_a_person(who) => Area::Users,
                _ => Area::Host,
            };
        }
        let services = ["SYSTEM", "CurrentControlSet", "Services"];
        if services
            .iter()
            .all(|s| parts.next().is_some_and(|p| same(p, s)))
        {
            Area::Services
        } else {
            Area::Host
        }
    }
}

/// Whether two names of keys or values are the same.
#[must_use]
pub fn same(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

/// Which of two names is first. None is if they are the [`same`].
#[must_use]
pub fn order(a: &str, b: &str) -> Ordering {
    let [a, b] = [a, b].map(|s| s.bytes().map(|b| b.to_ascii_lowercase()));
    a.cmp(b)
}

/// Whether `key` is `above` or below it.
#[must_use]
pub fn is_below(key: &str, above: &str) -> bool {
    key.get(..above.len()).is_some_and(|k| same(k, above))
        && matches!(key.as_bytes().get(above.len()), None | Some(b'\\'))
}

/// Whether the key `name` of `HKU` belongs to somebody, by the numbers that
/// Windows and the cloud give to people. The others are its own.
#[must_use]
pub fn is_a_person(name: &str) -> bool {
    let person = ["S-1-5-21-", "S-1-12-1-"];
    person
        .iter()
        .any(|p| name.get(..p.len()).is_some_and(|n| same(n, p)))
        && !name.contains('_')
}

impl FromStr for Pattern {
    type Err = String;

    fn from_str(text: &str) -> Result<Pattern, String> {
        let wrong = |why: &str| Err(format!("{text:?} {why}"));
        // A path may have a colon in it, but not one of ours.
        let (key, names) = text.split_once(':').unwrap_or((text, ""));
        let mut parts: Vec<String> = key.split('\\').map(str::to_owned).collect();
        let below = parts.pop_if(|p| p == "**").is_some();
        match parts.first_mut() {
            Some(p) if same(p, "HKLM") || same(p, "HKEY_LOCAL_MACHINE") => *p = "HKLM".into(),
            Some(p) if same(p, "HKU") || same(p, "HKEY_USERS") => *p = "HKU".into(),
            _ => return wrong("does not begin with HKLM or HKU"),
        }
        if parts.len() < 3 {
            return wrong("is too much: name a key further down");
        }
        if parts.iter().any(String::is_empty) {
            return wrong("has an empty name in it");
        }
        if parts.iter().any(|p| p.contains('*') && p != "*") {
            return wrong("has a * that is not a whole name");
        }
        let names = names.split('|').map(str::trim).filter(|n| !n.is_empty());
        Ok(Pattern {
            parts,
            below,
            names: names.map(str::to_owned).collect(),
        })
    }
}

impl fmt::Display for Pattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.parts.join("\\"))?;
        if self.below {
            f.write_str("\\**")?;
        }
        if !self.names.is_empty() {
            write!(f, ":{}", self.names.join("|"))?;
        }
        Ok(())
    }
}

impl Pattern {
    /// Its parts, the names of keys.
    #[must_use]
    pub fn parts(&self) -> &[String] {
        &self.parts
    }

    /// Whether all below the key are meant too.
    #[must_use]
    pub fn is_deep(&self) -> bool {
        self.below
    }

    /// Which values. Empty if all are.
    #[must_use]
    pub fn names(&self) -> &[String] {
        &self.names
    }

    /// Whether some of it may be in `area`.
    #[must_use]
    pub fn is_in(&self, area: Area) -> bool {
        match self.parts.as_slice() {
            [root, who, ..] if root == "HKU" && who == "*" => area != Area::Services,
            parts => Area::of_parts(parts.iter().map(String::as_str)) == area,
        }
    }

    /// Whether it is about the value `name` in the key `key`.
    #[must_use]
    pub fn covers(&self, key: &str, name: &str) -> bool {
        self.reaches(key, self.below) && self.has(name)
    }

    /// The same of what is left out.
    #[must_use]
    pub fn hides(&self, key: &str, name: &str) -> bool {
        self.reaches(key, self.below || self.names.is_empty()) && self.has(name)
    }

    fn has(&self, name: &str) -> bool {
        self.names.is_empty() || self.names.iter().any(|n| same(n, name))
    }

    fn reaches(&self, key: &str, below: bool) -> bool {
        let mut is = key.split('\\');
        let all = |p: &String| is.next().is_some_and(|i| p == "*" || same(p, i));
        self.parts.iter().all(all) && (below || is.next().is_none())
    }
}

/// The keys of `HKU` that are Windows' own and always there.
pub const SYSTEM: [&str; 3] = ["S-1-5-18", "S-1-5-19", "S-1-5-20"];

impl Scope {
    /// The keys to listen to, so that every change in `area` is heard, each
    /// with whether that is of all below it too. None for the people who are
    /// signed in: Windows cannot put away their keys while somebody listens.
    #[must_use]
    pub fn heard_at(&self, area: Area) -> Vec<(String, bool)> {
        let mut keys: Vec<(String, bool)> = Vec::new();
        if area == Area::Users {
            return keys;
        }
        let mut add = |parts: &[String], deep: bool| {
            let any = parts.iter().position(|p| p == "*");
            let parts = parts.get(..any.unwrap_or(parts.len()));
            keys.push((parts.unwrap_or_default().join("\\"), deep || any.is_some()));
        };
        for p in self.paths.iter().filter(|p| p.is_in(area)) {
            match p.parts.as_slice() {
                [root, who, rest @ ..] if root == "HKU" && who == "*" => {
                    for who in SYSTEM {
                        let mut parts = vec![root.clone(), who.to_owned()];
                        parts.extend_from_slice(rest);
                        add(&parts, p.below);
                    }
                }
                parts => add(parts, p.below),
            }
        }
        // Without those that one of the others hears too.
        let all = keys.clone();
        let mut i = 0;
        keys.retain(|(key, deep)| {
            let mut others = all.iter().enumerate().filter(|(j, _)| *j != i);
            let heard = others.any(|(j, (k, d))| {
                let same_key = same(k, key);
                (*d && is_below(key, k) && !(same_key && *deep && j > i))
                    || (same_key && d == deep && j < i)
            });
            i += 1;
            !heard
        });
        keys
    }

    /// Whether the value `name` in the key `key` is checked.
    #[must_use]
    pub fn covers(&self, key: &str, name: &str) -> bool {
        self.paths.iter().any(|p| p.covers(key, name)) && !self.hides(key, name)
    }

    /// Whether it is left out.
    #[must_use]
    pub fn hides(&self, key: &str, name: &str) -> bool {
        self.skip.iter().any(|p| p.hides(key, name))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn p(text: &str) -> Pattern {
        text.parse().unwrap()
    }

    #[test]
    fn a_pattern_is_what_it_says() {
        for text in [
            r"HKLM\SOFTWARE\A B\Run",
            r"HKLM\SOFTWARE\*\Run:one|Two",
            r"HKU\*\Software\Classes\x\**",
        ] {
            assert_eq!(p(text).to_string(), text);
        }
        let long = p(r"HKEY_LOCAL_MACHINE\SOFTWARE\x: a | b |");
        assert_eq!(long.to_string(), r"HKLM\SOFTWARE\x:a|b");
        for wrong in [
            "",
            r"HKCU\Software\x",
            r"HKLM\SOFTWARE",
            r"HKLM\SOFTWARE\**",
            r"HKLM\SOFTWARE\\x",
            r"HKLM\SOFTWARE\a*\x",
            r"HKLM\SOFTWARE\**\x",
        ] {
            assert!(wrong.parse::<Pattern>().is_err(), "{wrong}");
        }
    }

    #[test]
    fn what_is_usual_makes_sense() {
        let all: Vec<Pattern> = super::super::USUAL.iter().map(|t| p(t)).collect();
        for (i, a) in all.iter().enumerate() {
            assert_eq!(&a.to_string(), super::super::USUAL.get(i).unwrap());
            assert!(!all.iter().skip(i + 1).any(|b| b.parts == a.parts), "{a}");
            // It is somebody's password.
            assert!(!a.covers(
                r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
                "DefaultPassword"
            ));
        }
        for area in Area::ALL {
            assert!(all.iter().any(|a| a.is_in(area)), "{area:?}");
        }
    }

    #[test]
    fn a_value_is_covered_or_hidden() {
        let scope = Scope {
            paths: vec![p(r"HKLM\S\*\Run:a|b"), p(r"HKLM\T\x\**")],
            skip: vec![p(r"HKLM\T\x\no"), p(r"HKLM\S\*\Run:b")],
        };
        for (key, name, is) in [
            (r"HKLM\S\one\Run", "A", true),
            (r"HKLM\s\one\run", "b", false),
            (r"HKLM\S\one\Run", "c", false),
            (r"HKLM\S\one\Run\in", "a", false),
            (r"HKLM\S\one", "a", false),
            (r"HKLM\T\x", "", true),
            (r"HKLM\T\x\y\z", "q", true),
            (r"HKLM\T\x\NO", "q", false),
            (r"HKLM\T\x\no\z", "q", false),
            (r"HKLM\T\xy", "q", false),
        ] {
            assert_eq!(scope.covers(key, name), is, "{key} {name}");
        }
    }

    #[test]
    fn every_change_is_heard_and_none_twice() {
        let paths = [
            r"HKLM\S\a\**",
            r"HKLM\S\A\b",
            r"HKLM\S\a",
            r"HKLM\S\a\**",
            r"HKLM\S\c:x",
            r"HKLM\S\C:y",
            r"HKLM\S\d\*\e:z",
            r"HKLM\S\dd",
            r"HKLM\SYSTEM\CurrentControlSet\Services\*:x",
            r"HKLM\SYSTEM\CurrentControlSet\Services\y\z",
            r"HKU\*\R",
        ];
        let scope = Scope {
            paths: paths.map(p).to_vec(),
            skip: Vec::new(),
        };
        let heard = |area| {
            let keys = scope.heard_at(area).into_iter();
            keys.map(|(k, deep)| k + if deep { "+" } else { "" })
                .collect::<Vec<_>>()
        };
        let host = [
            r"HKLM\S\a+",
            r"HKLM\S\c",
            r"HKLM\S\d+",
            r"HKLM\S\dd",
            r"HKU\S-1-5-18\R",
            r"HKU\S-1-5-19\R",
            r"HKU\S-1-5-20\R",
        ];
        assert_eq!(heard(Area::Host), host);
        let services = [r"HKLM\SYSTEM\CurrentControlSet\Services+"];
        assert_eq!(heard(Area::Services), services);
        assert!(heard(Area::Users).is_empty());
    }

    #[test]
    fn each_key_is_in_one_area() {
        for (key, area) in [
            (r"HKLM\SOFTWARE\x", Area::Host),
            (r"HKLM\system\currentcontrolset\services\x", Area::Services),
            (r"HKLM\SYSTEM\CurrentControlSet\Control", Area::Host),
            (r"HKU\S-1-5-18\x", Area::Host),
            (r"HKU\.DEFAULT\x", Area::Host),
            (r"HKU\S-1-5-21-1-2-3-500\x", Area::Users),
            (r"HKU\S-1-12-1-1-2\x", Area::Users),
            (r"HKU\S-1-5-21-1-2-3-500_Classes\x", Area::Host),
        ] {
            assert_eq!(Area::of(key), area, "{key}");
        }
        let all = p(r"HKU\*\x");
        assert!(all.is_in(Area::Users) && all.is_in(Area::Host));
        assert!(!p(r"HKLM\SYSTEM\CurrentControlSet\Services\*").is_in(Area::Host));
    }
}
