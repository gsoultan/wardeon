// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Who somebody is that Windows knows by a number.

use std::collections::HashMap;

use wardeon_windows::account::{self, Sid};

/// The most that are kept. Who comes after them is asked for each time.
const MAX_KNOWN: usize = 5_000;

/// Who is from a domain, and who is a part of the web server. Of these it is
/// said where they are from, for others may have the same name.
const FROM_ELSEWHERE: &[&str] = &["S-1-5-21-", "S-1-12-1-", "S-1-5-82-"];

/// The names of accounts by their numbers.
#[derive(Debug, Default)]
pub struct Names {
    /// What the numbers of this host's own accounts begin with.
    computer: Option<Sid>,
    /// And whether to ask for each again.
    known: HashMap<Sid, (String, bool)>,
}

impl Names {
    /// Has them asked for again.
    pub fn forget(&mut self) {
        self.computer = account::computer().ok().or(self.computer);
        self.known.values_mut().for_each(|(_, old)| *old = true);
    }

    /// The name of `sid`, or the number if nobody knows one.
    pub fn of(&mut self, sid: &Sid) -> String {
        if let Some((name, false)) = self.known.get(sid) {
            return name.clone();
        }
        let name = self.ask(sid);
        // The servers of the domain may be away, and then it is as it was.
        let before = || self.known.get(sid).map(|(name, _)| name.clone());
        let name = name.or_else(before).unwrap_or_else(|| sid.to_string());
        if self.known.len() < MAX_KNOWN || self.known.contains_key(sid) {
            self.known.insert(*sid, (name.clone(), false));
        }
        name
    }

    fn ask(&self, sid: &Sid) -> Option<String> {
        let (domain, name) = sid.name()?;
        let number = sid.to_string();
        let own = self.computer.is_some_and(|c| sid.is_below(&c));
        let elsewhere = FROM_ELSEWHERE.iter().any(|s| number.starts_with(s));
        Some(if own || !elsewhere || domain.is_empty() {
            name
        } else {
            format!("{domain}\\{name}")
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn a_name_is_kept_while_nobody_can_say_it() {
        let mut names = Names::default();
        let system: Sid = "S-1-5-18".parse().unwrap();
        let name = names.of(&system);
        assert!(!name.is_empty() && !name.contains(['\\', '-']), "{name}");
        let nobody: Sid = "S-1-5-21-1-2-3-4".parse().unwrap();
        assert_eq!(names.of(&nobody), nobody.to_string());
        // As if it had one before.
        names.known.insert(nobody, ("CORP\\ann".into(), false));
        names.known.insert(system, ("before".into(), false));
        names.forget();
        assert_eq!(names.of(&nobody), "CORP\\ann");
        assert_eq!(names.of(&system), name);
    }
}
