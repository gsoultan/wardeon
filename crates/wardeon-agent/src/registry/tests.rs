// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::collections::BTreeMap;

use super::*;

const RUN: &str = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
const SERVICES: &str = r"HKLM\SYSTEM\CurrentControlSet\Services";
const EVE: &str = "S-1-5-21-1-2-3-1001";
const THEIR_RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";

/// A registry in memory: the values of each key, by its path.
#[derive(Default)]
struct Fake {
    keys: BTreeMap<String, BTreeMap<String, (u32, Vec<u8>)>>,
    /// Keys that cannot be read, and why.
    refused: BTreeMap<String, io::ErrorKind>,
    /// What happens when a key with that in its name is read: this is taken
    /// away, or put back.
    leaves: Option<(String, String)>,
    comes: Option<(String, Box<Fake>)>,
}

impl Fake {
    fn put(&mut self, key: &str, name: &str, kind: u32, bytes: Vec<u8>) {
        for (i, _) in key.match_indices('\\') {
            self.keys.entry(key[..i].to_owned()).or_default();
        }
        let key = self.keys.entry(key.to_owned()).or_default();
        key.insert(name.to_owned(), (kind, bytes));
    }

    fn set(&mut self, key: &str, name: &str, text: &str) {
        let bytes = text.encode_utf16().chain([0]).flat_map(u16::to_le_bytes);
        self.put(key, name, 1, bytes.collect());
    }

    fn number(&mut self, key: &str, name: &str, n: u32) {
        self.put(key, name, 4, n.to_le_bytes().to_vec());
    }

    fn remove(&mut self, key: &str) {
        self.keys.retain(|k, _| !is_below(k, key));
    }

    fn open(&self, key: &str) -> io::Result<()> {
        if let Some(e) = self.refused.get(key) {
            return Err((*e).into());
        }
        let there = self.keys.keys().any(|k| same(k, key));
        there.then_some(()).ok_or(io::ErrorKind::NotFound.into())
    }
}

impl Source for Fake {
    fn keys(&mut self, key: &str, each: &mut EachKey<'_>) -> io::Result<()> {
        self.open(key)?;
        let mut below = self.keys.keys().filter_map(|k| {
            let (above, name) = k.rsplit_once('\\')?;
            same(above, key).then_some(name)
        });
        below.all(each);
        Ok(())
    }

    fn values(&mut self, key: &str, names: &[String], each: &mut EachValue<'_>) -> io::Result<()> {
        if let Some((_, what)) = self.leaves.take_if(|(at, _)| key.contains(&**at)) {
            self.remove(&what);
        }
        if let Some((_, more)) = self.comes.take_if(|(at, _)| key.contains(&**at)) {
            self.keys.extend(more.keys);
        }
        self.open(key)?;
        for (_, values) in self.keys.iter().filter(|(k, _)| same(k, key)) {
            for (name, (kind, bytes)) in values {
                let is_asked_for = names.is_empty() || names.iter().any(|n| same(n, name));
                if is_asked_for && !each(name, *kind, bytes, bytes.len()) {
                    return Ok(());
                }
            }
        }
        Ok(())
    }
}

fn usual() -> Scope {
    Scope {
        paths: USUAL.iter().map(|p| p.parse().unwrap()).collect(),
        skip: Vec::new(),
    }
}

/// What is told when all of it is looked at: each event's action and sentence.
fn look(c: &mut Checker, of: &mut Fake) -> Vec<(String, String)> {
    let mut told = Vec::new();
    for area in Area::ALL {
        c.look(area, of, &mut |e| {
            let action = e.field(ecs::EVENT_ACTION).unwrap();
            told.push((action.to_owned(), e.message().to_owned()));
        });
    }
    told
}

fn said(told: &[(String, String)]) -> Vec<&str> {
    told.iter().map(|(_, m)| &**m).collect()
}

fn host() -> Fake {
    let mut r = Fake::default();
    r.set(
        RUN,
        "SecurityHealth",
        r"%windir%\system32\SecurityHealthSystray.exe",
    );
    r.set(
        &format!(r"{SERVICES}\Spooler"),
        "ImagePath",
        r"C:\Windows\System32\spoolsv.exe",
    );
    r.number(&format!(r"{SERVICES}\Spooler"), "Type", 0x110);
    r.set(&format!(r"HKU\{EVE}\{THEIR_RUN}"), "OneDrive", "x");
    // Which are nobody's, or looked at by another name.
    for other in ["S-1-5-80-1", &format!("{EVE}_Classes")] {
        r.set(&format!(r"HKU\{other}\{THEIR_RUN}"), "other", "x");
    }
    r
}

#[test]
fn a_value_that_is_new_or_changed_or_gone_is_told_of_once() {
    let mut r = host();
    let mut c = Checker::new("web-01", usual(), None).unwrap();
    let began = format!(
        "Began to check 4 values of the registry, in {} places",
        USUAL.len()
    );
    assert_eq!(look(&mut c, &mut r), [("baseline".into(), began)]);
    c.save().unwrap();
    assert_eq!(look(&mut c, &mut r), []);
    assert!(!c.unsaved());

    r.set(RUN, "evil", r"C:\Users\Public\evil.exe");
    let told = look(&mut c, &mut r);
    let new = format!(r"{RUN}\evil was created: C:\Users\Public\evil.exe");
    assert_eq!(told, [("created".to_owned(), new)]);
    assert!(c.unsaved());
    r.set(RUN, "evil", "");
    let changed = format!(r"{RUN}\evil was changed, from C:\Users\Public\evil.exe to nothing");
    assert_eq!(look(&mut c, &mut r), [("modified".into(), changed)]);
    r.keys.get_mut(RUN).unwrap().remove("evil");
    let gone = format!(r"{RUN}\evil was deleted; it was nothing");
    assert_eq!(look(&mut c, &mut r), [("deleted".into(), gone)]);
    r.remove(RUN);
    let told = look(&mut c, &mut r);
    assert!(
        told.len() == 1 && told[0].1.contains("SecurityHealth was deleted"),
        "{told:?}"
    );
    assert_eq!(look(&mut c, &mut r), []);
}

#[test]
fn an_event_has_what_a_rule_looks_at() {
    let mut r = host();
    let mut c = Checker::new("web-01", usual(), None).unwrap();
    look(&mut c, &mut r);
    let key = format!(r"HKU\{EVE}\Software\Classes\ms-settings\shell\open\command");
    r.set(&key, "", "cmd.exe");
    let digest = r"HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest";
    r.number(digest, "UseLogonCredential", 1);
    let mut told = Vec::new();
    for area in Area::ALL {
        c.look(area, &mut r, &mut |e| told.push(e.clone()));
    }
    assert_eq!(told.len(), 2);
    let (host, user) = (&told[0], &told[1]);
    let is = |e: &Event, name: &str, want: Option<&str>| assert_eq!(e.field(name), want, "{name}");
    for (name, want) in [
        ("registry.path", &*format!(r"{digest}\UseLogonCredential")),
        ("registry.hive", "HKLM"),
        ("registry.key", &digest[5..]),
        ("registry.value", "UseLogonCredential"),
        ("registry.data.type", "REG_DWORD"),
        ("registry.data.strings", "DWORD (0x00000001)"),
        ("host.name", "web-01"),
    ] {
        is(host, name, Some(want));
    }
    is(host, "user.id", None);
    assert_eq!(host.source(), source::INTEGRITY);
    is(user, "registry.path", Some(&format!(r"{key}\(Default)")));
    is(user, "user.id", Some(EVE));
    is(user, "registry.previous.data.strings", None);
}

/// What the agent did not see happen is told of all the same.
#[test]
fn what_changed_while_nobody_looked_is_found_later() {
    let dir = std::env::temp_dir().join(format!("wardeon-registry-{}", std::process::id()));
    let state = Some(dir.join("registry"));
    let mut r = host();
    let mut c = Checker::new("web-01", usual(), state.clone()).unwrap();
    assert!(!c.unsaved());
    look(&mut c, &mut r);
    assert!(c.unsaved());
    c.save().unwrap();
    assert!(!c.unsaved());
    look(&mut c, &mut r);
    assert!(!c.unsaved());
    // Somebody who has nothing that is checked is known from now on too.
    r.set(r"HKU\S-1-12-1-7", "x", "1");
    assert_eq!(look(&mut c, &mut r), []);
    assert!(c.unsaved());
    c.save().unwrap();

    r.set(RUN, "evil", "evil.exe");
    let mut again = Checker::new("web-01", usual(), state.clone()).unwrap();
    let told = look(&mut again, &mut r);
    assert_eq!(said(&told), [format!(r"{RUN}\evil was created: evil.exe")]);
    // The hub did not get that: it is told again.
    let mut again = Checker::new("web-01", usual(), state.clone()).unwrap();
    assert_eq!(look(&mut again, &mut r), told);

    // What is checked from now on is new to us and not to this host.
    let mut more = usual();
    more.paths.push(r"HKLM\SOFTWARE\Mine\**".parse().unwrap());
    more.skip.push(RUN.parse().unwrap());
    r.set(r"HKLM\SOFTWARE\Mine\a\b", "x", "1");
    let mut c = Checker::new("web-01", more, state).unwrap();
    let told = look(&mut c, &mut r);
    assert!(told.len() == 1 && told[0].0 == "baseline", "{told:?}");
    r.set(r"HKLM\SOFTWARE\Mine\a\b", "x", "2");
    r.set(RUN, "other", "1");
    let told = look(&mut c, &mut r);
    assert_eq!(
        said(&told),
        [r"HKLM\SOFTWARE\Mine\a\b\x was changed, from 1 to 2"]
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn what_cannot_be_read_is_not_gone() {
    let mut r = host();
    let mut c = Checker::new("web-01", usual(), None).unwrap();
    look(&mut c, &mut r);
    let denied = io::ErrorKind::PermissionDenied;
    for key in [RUN, SERVICES] {
        r.refused.insert(key.to_owned(), denied);
    }
    assert_eq!(look(&mut c, &mut r), []);
    r.refused.clear();
    assert_eq!(look(&mut c, &mut r), []);
    assert_eq!(c.len(), 4);
}

#[test]
fn whoever_signs_out_takes_their_keys_along_and_has_changed_nothing() {
    let mut r = host();
    let mut c = Checker::new("web-01", usual(), None).unwrap();
    look(&mut c, &mut r);
    assert_eq!(c.known.people.len(), 1);
    let hers = format!(r"HKU\{EVE}");
    let run = format!(r"{hers}\{THEIR_RUN}");
    // While she is looked at, and then she is not there.
    r.leaves = Some((EVE.to_owned(), hers.clone()));
    for _ in 0..2 {
        assert_eq!(look(&mut c, &mut r), []);
        assert!(!c.has_people());
    }
    assert!(r.leaves.is_none() && !r.keys.contains_key(&hers));
    // Back again, and somebody put something there meanwhile. At first she
    // leaves again before all of it was looked at.
    let late = format!(r"{EVE}\Environment");
    for at in [&late[..], "nowhere"] {
        r.set(&run, "OneDrive", "x");
        r.set(&run, "evil", "y");
        r.leaves = Some((at.to_owned(), hers.clone()));
        let want = format!(r"{run}\evil was created: y");
        let want = if at == "nowhere" { &[want][..] } else { &[] };
        assert_eq!(said(&look(&mut c, &mut r)), want, "{at}");
    }
    assert!(c.has_people());
    // Somebody who was never here begins with what Windows gives everybody.
    let his = r"HKU\S-1-5-21-1-2-3-1002";
    let bob = &*format!(r"{his}\{THEIR_RUN}");
    for at in [&late[..], "nowhere"] {
        r.set(bob, "OneDriveSetup", "z");
        r.leaves = Some((at.to_owned(), his.to_owned()));
        assert_eq!(look(&mut c, &mut r), [], "{at}");
    }
    r.set(bob, "evil", "z");
    assert_eq!(
        said(&look(&mut c, &mut r)),
        [format!(r"{bob}\evil was created: z")]
    );
    // He leaves, and is there again before all the others were looked at.
    let mut his_keys = Fake::default();
    his_keys.set(bob, "evil", "z");
    his_keys.set(bob, "OneDriveSetup", "z");
    r.remove(his);
    assert_eq!(look(&mut c, &mut r), []);
    r.comes = Some((late, Box::new(his_keys)));
    for _ in 0..2 {
        assert_eq!(look(&mut c, &mut r), []);
        assert!(r.comes.is_none());
    }
}

/// Windows makes a copy of some services each time that somebody signs in.
#[test]
fn a_copy_of_a_service_for_one_person_is_no_new_service() {
    let mut r = host();
    let svc = |name: &str| format!(r"{SERVICES}\{name}");
    let (image, dll) = (
        r"%SystemRoot%\system32\svchost.exe -k Unistack",
        "cdpusersvc.dll",
    );
    let mut put = |name: &str, kind: u32, image: &str, dll: &str| {
        r.set(&svc(name), "ImagePath", image);
        r.number(&svc(name), "Type", kind);
        r.set(&format!(r"{}\Parameters", svc(name)), "ServiceDll", dll);
    };
    put("CDPUserSvc", 0x60, image, dll);
    let mut c = Checker::new("web-01", usual(), None).unwrap();
    look(&mut c, &mut r);
    let mut put = |name: &str, kind: u32, image: &str, dll: &str| {
        r.set(&svc(name), "ImagePath", image);
        r.number(&svc(name), "Type", kind);
        r.set(&format!(r"{}\Parameters", svc(name)), "ServiceDll", dll);
        let came = look(&mut c, &mut r).len();
        r.remove(&svc(name));
        let went = look(&mut c, &mut r).len();
        assert_eq!(went, came);
        came
    };
    assert_eq!(put("CDPUserSvc_5f1c2", 0xe0, image, dll), 0);
    // It only looks like one.
    assert_eq!(put("CDPUserSvc_5f1c3", 0x10, image, dll), 3);
    assert_eq!(put("CDPUserSvc_5f1c4", 0xe0, "evil.exe", dll), 2);
    assert_eq!(put("CDPUserSvc_5f1c5", 0xe0, image, "evil.dll"), 1);
    assert_eq!(put("Other_5f1c6", 0xe0, image, dll), 3);
    for other in ["CDPUserSvc_evil", "CDPUserSvc_5f1", "CDPUserSvc_5f1c2abc9"] {
        assert_eq!(put(other, 0xe0, image, dll), 3, "{other}");
    }
}

#[test]
fn nobody_can_make_an_agent_keep_more_than_it_has_room_for() {
    let mut r = host();
    let mut c = Checker::new("web-01", usual(), None).unwrap();
    look(&mut c, &mut r);
    let run = format!(r"HKU\{EVE}\Software\Microsoft\Windows\CurrentVersion\Run");
    for i in 0..2 * MAX_VALUES_OF_A_PERSON {
        r.set(&run, &format!("{i}"), &"x".repeat(5000));
    }
    let told = look(&mut c, &mut r);
    assert_eq!(told.iter().filter(|(a, _)| a == "not-checked").count(), 1);
    assert!(c.len() <= MAX_VALUES_OF_A_PERSON + 3, "{}", c.len());
    assert!(told.iter().all(|(_, m)| m.len() < 1000));
    // Nor can they with others in place of those.
    for round in 0..3 {
        let values = r.keys.get_mut(&run).unwrap();
        values.clear();
        for i in 0..2 * MAX_VALUES_OF_A_PERSON {
            r.set(&run, &format!("{round} {i}"), "x");
        }
        let told = look(&mut c, &mut r);
        assert!(told.iter().all(|(a, _)| a == "created"), "{told:?}");
        assert!(c.len() <= MAX_VALUES_OF_A_PERSON + 3, "{}", c.len());
    }
    // Said once, and the others go on.
    r.set(RUN, "evil", "1");
    assert_eq!(
        said(&look(&mut c, &mut r)),
        [format!(r"{RUN}\evil was created: 1")]
    );

    // Below a key that is checked with all below it, how deep and how many.
    let deep = r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender";
    r.set(&format!(r"{deep}{}", r"\x".repeat(MAX_DEPTH)), "in", "1");
    r.set(
        &format!(r"{deep}{}", r"\x".repeat(MAX_DEPTH + 1)),
        "out",
        "1",
    );
    let told = look(&mut c, &mut r);
    assert!(
        told.len() == 1 && told[0].1.contains(r"\in was created"),
        "{told:?}"
    );
}

#[test]
fn what_two_patterns_are_about_is_told_once() {
    let mut r = host();
    let mut twice = usual();
    for more in [
        r"HKLM\software\microsoft\windows\currentversion\run:Evil|Security",
        r"HKLM\SYSTEM\currentcontrolset\services\SPOOLER",
        r"HKLM\SOFTWARE\Microsoft\Windows\**",
    ] {
        twice.paths.push(more.parse().unwrap());
    }
    let mut c = Checker::new("web-01", twice, None).unwrap();
    look(&mut c, &mut r);
    assert_eq!(c.len(), 4);
    for (text, told) in [
        ("1", "was created: 1"),
        ("2", "was changed, from 1 to 2"),
        ("", "was changed, from 2 to nothing"),
    ] {
        r.set(RUN, "evil", text);
        let want = format!(r"{RUN}\evil {told}");
        assert_eq!(said(&look(&mut c, &mut r)), [want]);
    }
    r.keys.get_mut(RUN).unwrap().remove("evil");
    assert_eq!(look(&mut c, &mut r).len(), 1);
    r.remove(&format!(r"{SERVICES}\Spooler"));
    assert_eq!(look(&mut c, &mut r).len(), 2);
    assert_eq!(c.len(), 2);
}

/// What was looked at is known, if there was nothing too.
#[test]
fn a_look_that_finds_nothing_is_worth_saving() {
    let mut c = Checker::new("web-01", usual(), None).unwrap();
    assert_eq!(look(&mut c, &mut Fake::default()).len(), 1);
    assert!(c.unsaved());
}

/// A registry in which each key has many others in it, and no end.
struct Endless {
    values: usize,
    people: usize,
}

impl Source for Endless {
    fn keys(&mut self, key: &str, each: &mut EachKey<'_>) -> io::Result<()> {
        if key == "HKU" {
            (0..self.people).all(|i| each(&format!("S-1-5-21-1-2-3-{i}")));
        } else {
            // There are more of them than anybody can wait for.
            (0_u64..).all(|i| each(&format!("{i:0>200}")));
        }
        Ok(())
    }

    fn values(&mut self, _: &str, names: &[String], each: &mut EachValue<'_>) -> io::Result<()> {
        if names.is_empty() {
            (0..self.values).all(|i| each(&format!("{i}"), 1, &[b'x'; 2000], 2000));
        }
        Ok(())
    }
}

#[test]
fn a_registry_without_end_is_looked_at_in_bounds() {
    for (values, people) in [(0, 1), (1, 1), (usize::MAX, 1), (1, 2 * MAX_PEOPLE)] {
        let mut host = Endless { values, people };
        let mut c = Checker::new("web-01", usual(), None).unwrap();
        for area in [Area::Users, Area::Host] {
            let (before, mut over) = (c.len(), 0);
            c.look(area, &mut host, &mut |e| {
                over += usize::from(e.field(ecs::EVENT_ACTION) == Some("not-checked"));
            });
            assert_eq!(over, usize::from(area == Area::Users));
            let text = |(_, e): (_, &Entry)| e.name.len() + e.value.text.len();
            let bytes: usize = c.known.values.iter().map(text).sum();
            assert!(bytes <= 2 * MAX_BYTES && c.len() - before <= MAX_BYTES / 1000);
            assert!(c.known.people.len() <= MAX_PEOPLE);
            assert!(c.found.names.text.capacity() <= KEEP_NAMES);
        }
    }
}
