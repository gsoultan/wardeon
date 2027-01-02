// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

#![allow(clippy::unwrap_used)]

use super::*;
use crate::testing::Dir;

/// A rule built in that others follow, and one of those.
const SSH_FAILED: &str = "SSH login failed";
const NOW: i64 = 1_800_000_000_000_000_000;

fn coffee(id: &str, level: &str) -> String {
    format!(
        "title: Coffee {id}\nid: {id}\nlevel: {level}\nlogsource:\n  product: linux\ndetection:\n  \
         sel:\n    message|contains: coffee\n  condition: sel\n"
    )
}

fn many(id: &str, of: &str) -> String {
    format!(
        "title: Much {id}\nid: {id}\nlevel: high\ncorrelation:\n  type: event_count\n  rules: \
         [{of}]\n  group-by: [host.name]\n  timespan: 1m\n  condition: {{gte: 3}}\n"
    )
}

fn open(dir: &Dir, folder: Option<&Dir>) -> Rules {
    let of = |d: &Dir| d.path().display().to_string();
    let settings = Settings::read(|n| match n {
        "WARDEON_HUB_DATA" => Some(of(dir)),
        "WARDEON_HUB_RULES" => folder.map(of),
        _ => None,
    });
    Rules::open(&settings.unwrap()).unwrap()
}

fn change(all: &Rules, what: &Change<'_>) -> Result<Changed, String> {
    let adopt = |rules: Arc<Ruleset>| {
        all.adopt(&rules);
        Ok(())
    };
    let done = all.change(what, "gembit", NOW, adopt);
    done.map_err(|e| e.to_string())
}

fn write(all: &Rules, text: &str) -> Result<Changed, String> {
    let (id, seen) = ("", 0);
    change(all, &Change::Write { text, id, seen })
}

/// The id of the built-in rule with this title.
fn built_in(all: &Rules, title: &str) -> String {
    let rules = all.now();
    let mut infos = rules.infos().iter();
    infos.find(|i| i.title == title).unwrap().id.clone()
}

fn state(all: &Rules, id: &str) -> Option<State> {
    let rules = all.now();
    let mut infos = rules.infos().iter();
    infos.find(|i| i.id == id).map(|i| i.state.clone())
}

#[test]
fn a_rule_is_written_changed_and_removed_and_a_restart_forgets_none_of_it() {
    let dir = Dir::new();
    let all = open(&dir, None);
    let before = all.now().running();
    let c = write(&all, &coffee("a", "high").replace('\n', "\r\n")).unwrap();
    assert_eq!((c.title.as_str(), c.other), ("Coffee a", None));
    assert_eq!(all.now().running(), before + 1);
    let found = all.get("a").unwrap().unwrap();
    assert_eq!(found.text, coffee("a", "high"));
    let own = found.own.unwrap();
    assert_eq!((own.by.as_str(), own.changed), ("gembit", NOW));

    let all = open(&dir, None);
    assert_eq!(state(&all, "a"), Some(State::Running));
    let text = &coffee("a", "low");
    let (id, seen) = ("a", NOW - 1);
    let late = change(&all, &Change::Write { text, id, seen }).unwrap_err();
    assert!(late.contains("gembit changed this rule"), "{late}");
    let seen = NOW;
    change(&all, &Change::Write { text, id, seen }).unwrap();
    assert_eq!(all.get("a").unwrap().unwrap().text, *text);

    change(&all, &Change::Remove("a")).unwrap();
    assert_eq!(state(&open(&dir, None), "a"), None);
    let gone = change(&all, &Change::Remove("a")).unwrap_err();
    assert!(gone.contains("no rule from the console"), "{gone}");
}

#[test]
fn what_cannot_run_is_refused_and_nothing_is_stored() {
    let dir = Dir::new();
    let all = open(&dir, None);
    let untested = coffee("a", "high");
    let fails = format!(
        "{untested}wardeon:\n  tests:\n    benign:\n      - source: sshd\n        message: \
         coffee\n"
    );
    let taken = coffee(&built_in(&all, SSH_FAILED), "low");
    for (text, why) in [
        ("", "there is no rule in this"),
        ("title: x", "has no `id`"),
        (&untested.replace("condition: sel", "condition: x"), "line "),
        (&fails, "its benign test 1 matches"),
        (&format!("{untested}---\n{untested}"), "one rule at a time"),
        (&taken, "has this `id`"),
        (&coffee(TELLS, "low"), "stays as it is"),
        (&coffee(&"a".repeat(129), "low"), "at most 128"),
        (&"#".repeat(MAX_TEXT_BYTES + 1), "at most 64 KiB"),
        (&many("b", "nobody"), "`nobody`, which is not running"),
    ] {
        let got = write(&all, text).unwrap_err();
        assert!(got.contains(why), "{got}, and not {why}");
        let tried = all.draft(text, "").err().unwrap().to_string();
        assert_eq!(tried, got);
    }
    let (text, id, seen) = (&coffee("b", "low"), "a", 0);
    let other = change(&all, &Change::Write { text, id, seen }).unwrap_err();
    assert!(other.contains("stays as it is, which is a"), "{other}");
    assert!(!dir.path().join(FILE).exists());
}

#[test]
fn a_rule_takes_the_place_of_a_built_in_one_until_it_is_removed() {
    let dir = Dir::new();
    let all = open(&dir, None);
    let id = &built_in(&all, "Agent removed from Wardeon");
    let found = all.get(id).unwrap().unwrap();
    assert!(
        found.text.starts_with("title: Agent removed"),
        "{}",
        found.text
    );
    assert!(found.text.ends_with('\n') && !found.text.contains("\n---"));
    let text = &found.text.replace("level: medium", "level: low");
    assert_ne!(*text, found.text);
    let seen = 0;
    let c = change(&all, &Change::Write { text, id, seen }).unwrap();
    assert_eq!(c.other.as_deref(), Some(builtin::ORIGIN));
    change(&all, &Change::Switch(id, false)).unwrap();
    assert_eq!(state(&all, id), Some(State::Off));
    let c = change(&all, &Change::Remove(id)).unwrap();
    assert_eq!(c.other.as_deref(), Some(builtin::ORIGIN));
    // It was the other one that was off.
    assert_eq!(state(&all, id), Some(State::Running));
    assert_eq!(all.get(id).unwrap().unwrap().text, found.text);
}

/// A hub must not quietly look for less than whoever changed one rule thinks.
#[test]
fn a_change_that_would_stop_another_rule_is_refused() {
    let dir = Dir::new();
    let all = open(&dir, None);
    let failed = &built_in(&all, SSH_FAILED);
    let found = all.get(failed).unwrap().unwrap();
    assert!(found.followed_by.iter().any(|t| t.contains("guess")));
    let running = all.now().running();
    let why = change(&all, &Change::Switch(failed, false)).unwrap_err();
    assert!(why.contains("would stop: it follows"), "{why}");
    write(&all, &coffee("a", "high")).unwrap();
    write(&all, &many("b", "a")).unwrap();
    for what in [Change::Remove("a"), Change::Switch("a", false)] {
        let why = change(&all, &what).unwrap_err();
        assert!(why.contains("\"Much b\" would stop"), "{why}");
    }
    assert_eq!(all.now().running(), running + 2);
    change(&all, &Change::Switch("b", false)).unwrap();
    change(&all, &Change::Switch("a", false)).unwrap();
    let why = change(&all, &Change::Switch("b", true)).unwrap_err();
    assert!(why.contains("which is not running"), "{why}");
    // Both stay off over a restart.
    let all = open(&dir, None);
    assert_eq!(all.now().running(), running);
    assert_eq!(all.get("b").unwrap().unwrap().switch.unwrap().by, "gembit");
}

#[test]
fn who_counts_what_another_rule_matches_hears_that_it_goes_quiet() {
    let dir = Dir::new();
    let all = open(&dir, None);
    write(&all, &coffee("a", "high")).unwrap();
    let text = many("b", "a");
    assert_eq!(all.draft(&text, "").ok().unwrap().silences, ["Coffee a"]);
    let loud = text.replace("  timespan", "  generate: true\n  timespan");
    assert!(all.draft(&loud, "").ok().unwrap().silences.is_empty());
    assert_eq!(write(&all, &text).unwrap().silences, ["Coffee a"]);
}

#[test]
fn nobody_turns_off_the_rule_that_tells_of_it() {
    let dir = Dir::new();
    let all = open(&dir, None);
    assert_eq!(built_in(&all, "What Wardeon looks for was changed"), TELLS);
    let why = change(&all, &Change::Switch(TELLS, false)).unwrap_err();
    assert_eq!(why, KEPT);
    let text = &all.get(TELLS).unwrap().unwrap().text;
    let (id, seen) = (TELLS, 0);
    let why = change(&all, &Change::Write { text, id, seen }).unwrap_err();
    assert_eq!(why, KEPT);
}

#[test]
fn the_folder_is_read_again_when_asked() {
    let (dir, folder) = (Dir::new(), Dir::new());
    let all = open(&dir, Some(&folder));
    let file = folder.path().join("mine.yml");
    let both = format!("{}---\n{}", coffee("a", "low"), coffee("c", "high"));
    std::fs::write(&file, &both).unwrap();
    assert_eq!(state(&all, "a"), None);
    change(&all, &Change::Reload).unwrap();
    assert_eq!(all.get("c").unwrap().unwrap().text, coffee("c", "high"));
    // What somebody took out of the folder is theirs to decide.
    std::fs::write(&file, coffee("a", "low")).unwrap();
    let why = write(&all, &coffee("d", "low")).unwrap_err();
    assert!(
        why.contains("\"Coffee c\" would stop: it is not in"),
        "{why}"
    );
    change(&all, &Change::Reload).unwrap();
    assert_eq!(state(&all, "c"), None);
    write(&all, &coffee("d", "low")).unwrap();
}

#[test]
fn what_a_later_version_wrote_is_kept() {
    let dir = Dir::new();
    let strange = "rule 7\nid z\nswitched sometimes\nby ann\nchanged 1\n";
    let more = "rule 8\nid y\nswitched off\nby ann\nchanged 1\nuntil 9\n";
    let file = dir.path().join(FILE);
    std::fs::write(&file, format!("{HEAD}\n{strange}{more}")).unwrap();
    let all = open(&dir, None);
    assert_eq!(all.book().unread.len(), 2);
    write(&all, &coffee("a", "low")).unwrap();
    let text = std::fs::read_to_string(&file).unwrap();
    assert!(text.contains(strange) && text.contains(more), "{text}");
    std::fs::write(&file, "wardeon-rules 2\n").unwrap();
    let settings = |n: &str| (n == "WARDEON_HUB_DATA").then(|| dir.path().display().to_string());
    assert!(Rules::open(&Settings::read(settings).unwrap()).is_err());
}
