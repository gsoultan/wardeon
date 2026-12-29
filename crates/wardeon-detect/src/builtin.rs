// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The rules Wardeon ships, from `rules/` at the root of the repository.

use crate::ruleset::Source;

/// Where a built-in rule says it came from.
pub const ORIGIN: &str = "built in";

macro_rules! files {
    ($($name:literal),* $(,)?) => {
        &[$(($name, include_str!(concat!("../../../rules/", $name)))),*]
    };
}

/// Each file's name and text.
const FILES: &[(&str, &str)] = files![
    "accounts.yml",
    "commands.yml",
    "gateon.yml",
    "privilege.yml",
    "ssh.yml",
    "system.yml",
    "web.yml",
];

/// The built-in rules, for [`crate::ruleset::Ruleset::load`].
pub fn sources() -> impl Iterator<Item = Source<'static>> {
    FILES.iter().map(|(_, text)| Source {
        origin: ORIGIN,
        text,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::ruleset::{Ruleset, State};

    #[test]
    fn every_built_in_rule_runs_and_brings_both_kinds_of_test() {
        let set = Ruleset::load(&sources().collect::<Vec<_>>());
        let bad: Vec<_> = set
            .infos()
            .iter()
            .filter(|i| i.state != State::Running || i.attack_tests == 0 || i.benign_tests == 0)
            .map(|i| (&i.title, &i.state, i.attack_tests, i.benign_tests))
            .collect();
        assert!(bad.is_empty(), "{bad:#?}");
        assert!(set.infos().len() >= 38);
        let loud: Vec<_> = set
            .infos()
            .iter()
            .filter(|i| i.every_event)
            .map(|i| &i.title)
            .collect();
        assert!(loud.is_empty(), "these run on every event: {loud:?}");
    }

    #[test]
    fn every_file_in_the_rules_folder_is_built_in() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../rules");
        let mut on_disk: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|f| f.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.ends_with(".yml"))
            .collect();
        on_disk.sort();
        let built_in: Vec<&str> = FILES.iter().map(|(n, _)| *n).collect();
        assert_eq!(on_disk, built_in);
    }
}
