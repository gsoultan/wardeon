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
    "audit.yml",
    "aws.yml",
    "behavior.yml",
    "commands.yml",
    "configuration.yml",
    "devices.yml",
    "docker.yml",
    "gateon.yml",
    "integrity.yml",
    "inventory.yml",
    "netflow.yml",
    "privilege.yml",
    "registry.yml",
    "sensors.yml",
    "ssh.yml",
    "system.yml",
    "threats.yml",
    "vulnerability.yml",
    "wardeon.yml",
    "web.yml",
    "windows.yml",
    "zeek.yml",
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
        assert!(set.infos().len() >= 190);
        // One with the id of another takes its place, and nobody would know.
        let twice: Vec<_> = set
            .infos()
            .iter()
            .filter(|i| i.replaced.is_some())
            .collect();
        assert!(twice.is_empty(), "{twice:#?}");
        let loud: Vec<_> = set
            .infos()
            .iter()
            .filter(|i| i.every_event)
            .map(|i| &i.title)
            .collect();
        assert!(loud.is_empty(), "these run on every event: {loud:?}");
    }

    /// By the Sigma standard, a rule that a correlation follows raises no
    /// alert of its own unless the correlation says `generate: true`. That
    /// is easy to do to a rule by accident, so those meant to be quiet are
    /// named here.
    #[test]
    fn only_the_rules_meant_to_be_quiet_raise_no_alert() {
        let set = Ruleset::load(&sources().collect::<Vec<_>>());
        let quiet: Vec<_> = set
            .infos()
            .iter()
            .filter(|i| !i.raises && i.level > wardeon_core::Severity::Info)
            .map(|i| i.title.as_str())
            .collect();
        assert_eq!(
            quiet,
            [
                "Login to a device failed",
                "SSH login failed",
                "Sign-in to the console failed",
                "Wrong code for the second factor",
                "Sign-in to Windows failed",
                "Password of SQL Server wrong",
            ]
        );
    }

    /// What the rules go by is what the agent's package has the kernel record.
    #[test]
    fn what_the_audit_rules_look_at_is_recorded() {
        const RECORDED: &str = include_str!("../../../packaging/agent/audit.rules");
        let (_, rules) = FILES.iter().find(|(n, _)| *n == "audit.yml").unwrap();
        let calls: Vec<&str> = RECORDED
            .lines()
            .filter(|l| l.starts_with("-a "))
            .flat_map(|l| l.split(" -S ").nth(1).unwrap().split(' ').next())
            .flat_map(|names| names.split(','))
            .collect();
        for call in rules.split(" SYSCALL=").skip(1) {
            let name = call.split([' ', '\n']).next().unwrap();
            assert!(calls.contains(&name), "nobody records {name}");
        }
        let all = |text: &'static str, before| {
            let keys = text.split(before).skip(1);
            let mut keys: Vec<&str> = keys.map(|k| k.split(['"', '\n']).next().unwrap()).collect();
            keys.sort_unstable();
            keys.dedup();
            keys
        };
        let recorded = all(RECORDED, " -k wardeon-");
        let used = all(rules, "key=\"wardeon-");
        assert!(used.len() > 2);
        for key in used {
            assert!(recorded.contains(&key), "no rule has the key {key}");
        }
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
