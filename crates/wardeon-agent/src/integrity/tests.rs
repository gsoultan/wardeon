// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The checker against real files, in a folder of the test's own.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::fs;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
#[cfg(unix)]
use std::os::unix::process::CommandExt;

use super::*;

/// Keeps what a checker says.
#[derive(Default)]
struct Heard {
    events: Vec<Event>,
    watched: BTreeSet<PathBuf>,
    rests: usize,
}

impl Host for Heard {
    fn watch(&mut self, dir: &Path) {
        self.watched.insert(dir.to_path_buf());
    }
    fn send(&mut self, event: &Event) {
        self.events.push(event.clone());
    }
    fn rest(&mut self) {
        self.rests += 1;
    }
}

struct World {
    dir: PathBuf,
    scope: Scope,
    heard: Heard,
}

impl World {
    /// A folder `etc` with two files and a folder `home`, all checked but
    /// for `etc/skipped` and what is not in an `.ssh` of `home`.
    fn new(name: &str) -> World {
        let dir = std::env::temp_dir().join(format!("wardeon-files-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        for d in ["etc/cron.d", "home/eve"] {
            fs::create_dir_all(dir.join(d)).unwrap();
        }
        fs::write(dir.join("etc/passwd"), "root:x:0:0\n").unwrap();
        fs::write(dir.join("etc/cron.d/backup"), "0 1 * * * root backup\n").unwrap();
        let scope = Scope {
            paths: vec![dir.join("etc"), dir.join("home/*/.ssh")],
            skip: vec![dir.join("etc/skipped")],
        }
        .by_real_names();
        World {
            dir: os::whole(&dir),
            scope,
            heard: Heard::default(),
        }
    }

    fn at(&self, path: &str) -> PathBuf {
        self.dir.join(path)
    }

    /// A checker that starts and has looked at everything.
    fn start(&mut self) -> Checker {
        let state = Some(self.at("state/files"));
        let mut c = Checker::new("web-01", self.scope.clone(), state).unwrap();
        c.scan(&mut self.heard);
        c
    }

    /// One that has also read it and saved what it knows.
    fn saved(&mut self) -> Checker {
        let mut c = self.start();
        c.read_on(later(), &mut self.heard);
        assert!(!c.has_unread());
        c.save().unwrap();
        self.heard.events.clear();
        c
    }

    /// What was said since the last time: the action, the path from this
    /// folder on, and what changed.
    fn said(&mut self) -> Vec<String> {
        // With the same slashes on every system.
        let dir = format!("{}/", self.dir.display()).replace('\\', "/");
        let events = std::mem::take(&mut self.heard.events);
        let line = |e: &Event| {
            assert_eq!(e.source(), "wardeon.integrity");
            assert_eq!(e.field("host.name"), Some("web-01"));
            let f = |n| e.field(n).unwrap_or_default();
            let path = f("file.path").replace('\\', "/");
            let path = path.trim_start_matches(&dir);
            let line = [f("event.action"), path, f("file.changed")].join(" ");
            line.trim_end().to_owned()
        };
        events.iter().map(line).collect()
    }
}

/// What is at `path`.
#[cfg(unix)]
fn look(path: &Path) -> Found {
    Eyes::default().look(path).unwrap()
}

fn later() -> Instant {
    Instant::now() + Duration::from_secs(60)
}

/// What was said, in an order that does not depend on the file system.
#[cfg(unix)]
fn sorted(mut lines: Vec<String>) -> Vec<String> {
    lines.sort_unstable();
    lines
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn the_first_look_says_that_it_began_and_not_every_file() {
    let mut w = World::new("first");
    let mut c = w.start();
    let e = &w.heard.events[0];
    assert_eq!(e.field("event.action"), Some("baseline"));
    // etc, etc/passwd, etc/cron.d and etc/cron.d/backup.
    assert_eq!(e.field("file.count"), Some("4"));
    let said = e.message().replace('\\', "/");
    assert!(said.contains("home/*/.ssh"), "{said}");
    assert_eq!((w.heard.events.len(), c.len()), (1, 4));
    for d in ["etc", "etc/cron.d", "home", "home/eve", ""] {
        assert!(w.heard.watched.contains(&w.at(d)), "{d}");
    }
    w.heard.events.clear();
    c.scan(&mut w.heard);
    assert!(w.said().is_empty(), "nothing changed");
}

#[cfg(unix)]
#[test]
fn each_kind_of_change_is_told_once_and_says_what_is_different() {
    let mut w = World::new("kinds");
    let mut c = w.saved();
    fs::write(w.at("etc/passwd"), "root:x:0:0\neve:x:0:0\n").unwrap();
    c.check(&w.at("etc/passwd"), &mut w.heard);
    let e = w.heard.events[0].clone();
    assert_eq!(w.said(), ["modified etc/passwd content"]);
    assert_eq!(e.field("file.size"), Some("21"));
    assert_eq!(e.field("file.previous.size"), Some("11"));
    assert_ne!(
        e.field("file.hash.sha256"),
        e.field("file.previous.hash.sha256")
    );
    let end = "etc/passwd was changed: its content, from 11 to 21 bytes";
    assert!(e.message().ends_with(end), "{}", e.message());

    fs::set_permissions(w.at("etc/passwd"), fs::Permissions::from_mode(0o4755)).unwrap();
    c.check(&w.at("etc/passwd"), &mut w.heard);
    let e = w.heard.events[0].clone();
    assert_eq!(w.said(), ["attributes-modified etc/passwd mode"]);
    assert_eq!(e.field("file.mode"), Some("4755"));
    assert_eq!(e.field("file.previous.mode"), Some("0644"));

    fs::write(w.at("etc/cron.d/x"), "").unwrap();
    symlink("/etc/shadow", w.at("etc/link")).unwrap();
    c.scan(&mut w.heard);
    let link = w
        .heard
        .events
        .iter()
        .find(|e| e.field("file.type") == Some("symlink"));
    assert_eq!(link.unwrap().field("file.target_path"), Some("/etc/shadow"));
    let mut said = w.said();
    said.sort();
    assert_eq!(said, ["created etc/cron.d/x", "created etc/link"]);

    fs::remove_file(w.at("etc/link")).unwrap();
    symlink("/etc/passwd", w.at("etc/link")).unwrap();
    c.check(&w.at("etc/link"), &mut w.heard);
    assert_eq!(w.said(), ["modified etc/link content"]);

    fs::remove_dir_all(w.at("etc/cron.d")).unwrap();
    c.check(&w.at("etc/cron.d"), &mut w.heard);
    assert_eq!(
        w.said(),
        [
            "deleted etc/cron.d",
            "deleted etc/cron.d/backup",
            "deleted etc/cron.d/x"
        ]
    );
    c.scan(&mut w.heard);
    assert!(w.said().is_empty(), "each was told already");
}

/// Reading all of a host takes minutes. What is told must not wait for it,
/// and nothing that changes meanwhile may be taken for how it always was.
#[cfg(unix)]
#[test]
fn what_changes_before_all_is_read_is_told() {
    let mut w = World::new("unread");
    for i in 0..4 {
        fs::write(w.at("etc").join(i.to_string()), vec![i; STRETCH]).unwrap();
    }
    symlink("/etc/shadow", w.at("etc/link")).unwrap();
    let mut c = w.start();
    assert_eq!((w.said(), w.heard.rests), (vec!["baseline".to_owned()], 0));
    c.save().unwrap();

    // One is told of before it is read, one while it is, and a link, which
    // has no size or times that say what it was.
    fs::write(w.at("etc/1"), "x").unwrap();
    c.check(&w.at("etc/1"), &mut w.heard);
    fs::remove_file(w.at("etc/link")).unwrap();
    symlink("/etc/passwd", w.at("etc/link")).unwrap();
    c.check(&w.at("etc/link"), &mut w.heard);
    let mut told = ["modified etc/1 content", "modified etc/link content"].to_vec();
    assert_eq!(w.said(), told);
    // `0` to its end, and some of `2`.
    while c.reading.as_ref().is_none_or(|(p, ..)| *p != w.at("etc/2")) {
        c.read_on(Instant::now(), &mut w.heard);
    }
    assert_eq!((w.said().len(), w.heard.rests), (0, 1));
    fs::write(w.at("etc/2"), "x").unwrap();
    c.read_on(later(), &mut w.heard);
    assert_eq!(w.said(), ["modified etc/2 content"]);
    assert!(!c.has_unread());
    c.scan(&mut w.heard);
    assert!(w.said().is_empty());

    // It was stopped before it could save that: it reads them once more.
    let mut c = w.start();
    told.insert(1, "modified etc/2 content");
    assert_eq!(sorted(w.said()), told);
    assert!(c.has_unread());
    w.heard.rests = 0;
    c.read_on(later(), &mut w.heard);
    assert_eq!(w.heard.rests, 2);
    c.save().unwrap();
    let mut c = w.start();
    c.read_on(later(), &mut w.heard);
    assert_eq!((w.said().len(), w.heard.rests), (0, 2), "all is known");
    let times = fs::metadata(w.at("etc/3")).unwrap().modified().unwrap();
    fs::write(w.at("etc/3"), vec![9; STRETCH]).unwrap();
    let f = fs::File::options().write(true).open(w.at("etc/3")).unwrap();
    f.set_modified(times).unwrap();
    c.scan(&mut w.heard);
    assert_eq!(w.said(), ["modified etc/3 content"]);
}

/// A large file does not hold up what else there is to do.
#[test]
fn a_file_is_read_in_parts_and_as_one() {
    let mut w = World::new("parts");
    fs::write(w.at("etc/a"), vec![7; 3 * PIECE]).unwrap();
    let mut c = w.start();
    c.save().unwrap();
    let mut turns = 0;
    while c.has_unread() {
        c.read_on(Instant::now(), &mut w.heard);
        turns += 1;
    }
    assert!((4..=6).contains(&turns), "{turns}");
    assert!(c.unsaved(), "it would be read again after each start");
    w.heard.events.clear();
    // Its times are other ones, and its content is what it was.
    fs::write(w.at("etc/a"), vec![7; 3 * PIECE]).unwrap();
    c.scan(&mut w.heard);
    assert!(w.said().is_empty());
}

/// A file whose content, size and times were all put back is still found:
/// the time its inode changed is not one that can be set.
#[test]
fn a_change_that_hides_its_times_is_found() {
    let mut w = World::new("hide");
    let mut c = w.saved();
    let at = w.at("etc/passwd");
    let times = fs::metadata(&at).unwrap().modified().unwrap();
    fs::write(&at, "root:x:0:1\n").unwrap();
    let f = fs::File::options().write(true).open(&at).unwrap();
    f.set_modified(times).unwrap();
    c.scan(&mut w.heard);
    assert_eq!(w.said(), ["modified etc/passwd content"]);
}

#[test]
fn a_file_written_again_as_it_was_is_no_change() {
    let mut w = World::new("again");
    let mut c = w.saved();
    fs::write(w.at("etc/new"), "root:x:0:0\n").unwrap();
    fs::rename(w.at("etc/new"), w.at("etc/passwd")).unwrap();
    c.check(&w.at("etc/passwd"), &mut w.heard);
    c.check(&w.at("etc/new"), &mut w.heard);
    // What is in a folder changes its times, which is not about the folder.
    c.scan(&mut w.heard);
    assert!(w.said().is_empty());
}

#[test]
fn what_changed_while_the_agent_was_off_is_told_when_it_starts() {
    let mut w = World::new("off");
    drop(w.saved());
    fs::write(w.at("etc/passwd"), "eve\n").unwrap();
    fs::write(w.at("etc/cron.d/x"), "").unwrap();
    fs::remove_file(w.at("etc/cron.d/backup")).unwrap();
    let mut c = w.start();
    let mut said = w.said();
    said.sort();
    let all = [
        "created etc/cron.d/x",
        "deleted etc/cron.d/backup",
        "modified etc/passwd content",
    ];
    assert_eq!(said, all);
    // The hub did not take them before the agent was gone: told again.
    let mut again = w.start();
    let mut said = w.said();
    said.sort();
    assert_eq!(said, all);
    assert!(c.unsaved() && again.unsaved());
    again.save().unwrap();
    c = w.start();
    assert!(w.said().is_empty() && !c.unsaved());
    c.save().unwrap();
}

/// Checking more than before must not call every file there new.
#[test]
fn a_path_added_to_the_settings_begins_quietly_and_one_taken_out_ends_so() {
    let mut w = World::new("more");
    drop(w.saved());
    fs::create_dir_all(w.at("srv")).unwrap();
    fs::write(w.at("srv/app"), "1").unwrap();
    fs::write(w.at("etc/cron.d/x"), "").unwrap();
    w.scope.paths = vec![w.at("etc"), w.at("srv")];
    let mut c = w.start();
    assert_eq!(w.said(), ["created etc/cron.d/x", "baseline"]);
    fs::write(w.at("srv/app"), "2").unwrap();
    c.check(&w.at("srv/app"), &mut w.heard);
    assert_eq!(w.said(), ["modified srv/app content"]);
    c.save().unwrap();
    w.scope.paths = vec![w.at("srv")];
    let c = w.start();
    assert_eq!((w.said(), c.len()), (vec!["baseline".to_owned()], 2));
}

#[test]
fn what_is_skipped_or_outside_is_never_looked_at() {
    let mut w = World::new("skip");
    let mut c = w.saved();
    fs::create_dir_all(w.at("etc/skipped/deep")).unwrap();
    fs::write(w.at("etc/skipped/deep/x"), "").unwrap();
    fs::write(w.at("home/eve/photo"), "").unwrap();
    for p in ["etc/skipped", "etc/skipped/deep/x", "home/eve/photo"] {
        assert!(!c.cares(&w.at(p)), "{p}");
        c.check(&w.at(p), &mut w.heard);
    }
    c.scan(&mut w.heard);
    assert!(w.said().is_empty());
    assert!(!w.heard.watched.contains(&w.at("etc/skipped")));
}

#[test]
fn keys_put_in_a_new_home_are_found() {
    let mut w = World::new("home");
    let mut c = w.saved();
    fs::create_dir_all(w.at("home/bob/.ssh")).unwrap();
    fs::write(w.at("home/bob/.ssh/authorized_keys"), "ssh-ed25519 A\n").unwrap();
    assert!(c.cares(&w.at("home/bob")));
    c.check(&w.at("home/bob"), &mut w.heard);
    let keys = "created home/bob/.ssh/authorized_keys";
    assert_eq!(w.said(), ["created home/bob/.ssh", keys]);
    assert!(w.heard.watched.contains(&w.at("home/bob/.ssh")));
    fs::remove_dir_all(w.at("home/bob")).unwrap();
    c.check(&w.at("home/bob"), &mut w.heard);
    let gone = "deleted home/bob/.ssh/authorized_keys";
    assert_eq!(w.said(), ["deleted home/bob/.ssh", gone]);
}

/// What cannot be read may well be there. A folder that is closed for a while
/// must not make every file in it deleted and then new.
#[cfg(unix)]
#[test]
fn a_folder_that_cannot_be_read_is_not_an_empty_one() {
    let mut w = World::new("closed");
    if fs::metadata(&w.dir).unwrap().uid() == 0 {
        // Root may read every folder, so this is for somebody else to try,
        // from where they can get at it.
        let tests = w.at("tests");
        fs::copy(std::env::current_exe().unwrap(), &tests).unwrap();
        for p in [&w.dir, &tests] {
            fs::set_permissions(p, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let me = "integrity::tests::a_folder_that_cannot_be_read_is_not_an_empty_one";
        let mut other = std::process::Command::new(&tests);
        let other = other.args(["--exact", me]).uid(65534).gid(65534);
        let out = other.current_dir("/").output().unwrap();
        let said = String::from_utf8_lossy(&out.stdout);
        assert!(said.contains("1 passed"), "{said}");
        return;
    }
    let mut c = w.saved();
    let close = |mode| {
        let mode = fs::Permissions::from_mode(mode);
        fs::set_permissions(w.dir.join("etc/cron.d"), mode).unwrap();
    };
    close(0o000);
    c.scan(&mut w.heard);
    c.check(&w.at("etc/cron.d/backup"), &mut w.heard);
    close(0o755);
    fs::write(w.at("etc/cron.d/x"), "").unwrap();
    c.scan(&mut w.heard);
    let mode = "attributes-modified etc/cron.d mode";
    assert_eq!(w.said(), [mode, mode, "created etc/cron.d/x"]);
}

/// Anybody can put a pipe in their own `.ssh`. Opening one waits for its
/// other end, for ever if need be.
#[cfg(unix)]
#[test]
fn a_pipe_does_not_hold_the_checker_and_a_large_file_is_read_in_turns() {
    let mut w = World::new("pipe");
    let mut c = w.saved();
    let made = std::process::Command::new("mkfifo")
        .arg(w.at("etc/pipe"))
        .status();
    assert!(made.unwrap().success());
    c.scan(&mut w.heard);
    assert_eq!(w.heard.events[0].field("file.type"), Some("other"));
    assert_eq!(w.said(), ["created etc/pipe"]);
    // As if it had been a file a moment ago.
    let mut file = look(&w.at("etc/passwd"));
    file.size = 1;
    // Lets it go on if it does wait, so that this test fails and ends.
    let pipe = w.at("etc/pipe");
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(4));
        let other_end = fs::OpenOptions::new().read(true).write(true).open(pipe);
        std::thread::sleep(Duration::from_secs(1));
        drop(other_end);
    });
    let began = std::time::Instant::now();
    assert_eq!(c.hash(&w.at("etc/pipe"), &file, &mut w.heard), None);
    assert!(began.elapsed() < Duration::from_secs(3), "it waited");

    fs::write(w.at("etc/large"), vec![7; 4 * STRETCH]).unwrap();
    w.heard.rests = 0;
    c.check(&w.at("etc/large"), &mut w.heard);
    assert_eq!(w.said(), ["created etc/large"]);
    assert!((3..=5).contains(&w.heard.rests), "{}", w.heard.rests);

    let huge = fs::File::create(w.at("etc/huge")).unwrap();
    huge.set_len(MAX_HASHED + 1).unwrap();
    w.heard.rests = 0;
    c.check(&w.at("etc/huge"), &mut w.heard);
    assert_eq!((w.said().len(), w.heard.rests), (1, 0), "it was read");
}

/// The agent may read what a user may not. A user who puts a link in place
/// of a file, or of the folder it is in, at just the right moment must not
/// have it read something else in their name.
#[cfg(unix)]
#[test]
fn a_file_swapped_for_a_link_is_not_read() {
    let mut w = World::new("swap");
    let mut c = w.start();
    for d in ["home/eve/.ssh", "root"] {
        fs::create_dir_all(w.at(d)).unwrap();
    }
    fs::write(w.at("root/key"), "secret").unwrap();
    let theirs = w.at("home/eve/.ssh/key");
    fs::write(&theirs, "public").unwrap();
    let seen = look(&theirs);
    assert!(c.hash(&theirs, &seen, &mut w.heard).is_some());

    fs::rename(&theirs, w.at("home/eve/key")).unwrap();
    symlink(w.at("root/key"), &theirs).unwrap();
    assert_eq!(c.hash(&theirs, &seen, &mut w.heard), None);
    // To the very same file.
    fs::remove_file(&theirs).unwrap();
    symlink(w.at("home/eve/key"), &theirs).unwrap();
    assert_eq!(c.hash(&theirs, &seen, &mut w.heard), None);

    fs::rename(w.at("home/eve/.ssh"), w.at("home/eve/old")).unwrap();
    symlink(w.at("root"), w.at("home/eve/.ssh")).unwrap();
    assert_eq!(c.hash(&theirs, &seen, &mut w.heard), None);
}

/// A package is unpacked file by file next to the old ones and then renamed,
/// which would be told as 300 changes for a package of 100 programs that are
/// the same as before.
#[cfg(unix)]
#[test]
fn a_package_being_installed_is_not_told_step_by_step() {
    let mut w = World::new("package");
    fs::create_dir_all(w.at("home/eve/.ssh")).unwrap();
    let mut c = w.saved();
    fs::write(w.at("etc/passwd.dpkg-new"), "root\neve\n").unwrap();
    fs::hard_link(w.at("etc/passwd"), w.at("etc/passwd.dpkg-tmp")).unwrap();
    fs::write(w.at("etc/new;66f0a1b2"), "").unwrap();
    c.scan(&mut w.heard);
    assert_eq!(w.said(), [""; 0]);
    fs::rename(w.at("etc/passwd.dpkg-new"), w.at("etc/passwd")).unwrap();
    fs::remove_file(w.at("etc/passwd.dpkg-tmp")).unwrap();
    fs::rename(w.at("etc/new;66f0a1b2"), w.at("etc/new")).unwrap();
    c.scan(&mut w.heard);
    c.look_again(&mut w.heard);
    let want = ["created etc/new", "modified etc/passwd content"];
    assert_eq!(sorted(w.said()), want);
    assert!(!c.has_passing());

    // Nothing hides behind such a name for long, and a user not at all.
    let left = ["etc/x.dpkg-new", "etc/x;0123abcd"];
    let other = ["etc/x.dpkg-old", "etc/x;0123abcg", "etc/;0123abcd"];
    let users = ["home/eve/.ssh/x.dpkg-new"];
    for p in left.iter().chain(&other).chain(&users) {
        fs::write(w.at(p), "").unwrap();
    }
    c.scan(&mut w.heard);
    let want = other.iter().chain(&users);
    let want = sorted(want.map(|p| format!("created {p}")).collect());
    assert_eq!(sorted(w.said()), want);
    c.look_again(&mut w.heard);
    assert_eq!(w.said(), [""; 0]);
    assert!(c.has_passing());
    c.patience = Duration::ZERO;
    c.look_again(&mut w.heard);
    let want = left.map(|p| format!("created {p}"));
    assert_eq!(sorted(w.said()), sorted(want.to_vec()));
    assert!(!c.has_passing());
}

/// A user who fills their own `.ssh` must not leave the agent without room,
/// or time, for the rest of the host.
#[cfg(unix)]
#[test]
fn a_user_can_only_blind_the_agent_to_their_own_files() {
    let mut w = World::new("user");
    let mut c = w.saved();
    fs::create_dir_all(w.at("home/eve/.ssh/deep")).unwrap();
    for i in 0..MAX_OF_A_USER + 50 {
        fs::write(w.at("home/eve/.ssh").join(i.to_string()), "").unwrap();
    }
    let sparse = |p: PathBuf| {
        let f = fs::File::create(p).unwrap();
        f.set_len(MAX_HASHED_OF_A_USER + 1).unwrap();
    };
    c.scan(&mut w.heard);
    // Of .ssh, deep and all the others; that so many were not is said too.
    assert_eq!(w.said().len(), MAX_OF_A_USER + 1);
    assert!(c.is_a_users(&w.at("home/eve/.ssh/1")));

    fs::write(w.at("etc/cron.d/x"), "").unwrap();
    c.scan(&mut w.heard);
    assert_eq!(w.said(), ["created etc/cron.d/x"]);
    assert!(!c.is_a_users(&w.at("etc/cron.d/x")));

    fs::remove_dir_all(w.at("home/eve/.ssh")).unwrap();
    c.scan(&mut w.heard);
    w.heard.events.clear();
    fs::create_dir_all(w.at("home/eve/.ssh")).unwrap();
    sparse(w.at("home/eve/.ssh/x"));
    sparse(w.at("etc/x"));
    c.scan(&mut w.heard);
    for e in &w.heard.events {
        let theirs = e.field("file.path").unwrap().contains("home");
        assert_eq!(e.field("file.hash.sha256").is_none(), theirs, "{e:?}");
    }
    // One that grows while it is read ends there too.
    let growing = w.at("home/eve/.ssh/x");
    let mut seen = look(&growing);
    seen.size = 1;
    assert_eq!(c.hash(&growing, &seen, &mut w.heard), None);
}

#[test]
fn a_hash_is_that_of_the_whole_content() {
    let mut w = World::new("hash");
    let mut c = w.saved();
    fs::write(w.at("etc/abc"), "abc").unwrap();
    c.check(&w.at("etc/abc"), &mut w.heard);
    // The example in FIPS 180-4.
    assert_eq!(
        w.heard.events[0].field("file.hash.sha256"),
        Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    );
}

#[test]
fn more_changes_than_are_kept_apart_are_all_saved() {
    let mut w = World::new("many");
    let mut c = w.saved();
    for i in 0..MAX_TOUCHED + 10 {
        fs::write(w.at("etc/cron.d").join(i.to_string()), "").unwrap();
    }
    c.check(&w.at("etc/cron.d"), &mut w.heard);
    assert_eq!(w.said().len(), MAX_TOUCHED + 10);
    assert!(c.touched.is_empty() && c.unsaved());
    c.save().unwrap();
    // And when the file they are saved in is taken away.
    fs::remove_file(w.at("state/files")).unwrap();
    fs::write(w.at("etc/cron.d/0"), "x").unwrap();
    c.check(&w.at("etc/cron.d/0"), &mut w.heard);
    c.save().unwrap();
    w.heard.events.clear();
    let c = w.start();
    assert_eq!((w.said(), c.len()), (vec![], MAX_TOUCHED + 14));
}

#[cfg(windows)]
#[test]
fn a_change_to_attributes_and_to_rights_is_told() {
    let mut w = World::new("rights");
    let mut c = w.saved();
    let at = w.at("etc/passwd");
    let mut p = fs::metadata(&at).unwrap().permissions();
    p.set_readonly(true);
    fs::set_permissions(&at, p.clone()).unwrap();
    c.check(&at, &mut w.heard);
    let e = w.heard.events[0].clone();
    // Under Wine this is a change of rights as well.
    let told = "attributes-modified etc/passwd attributes";
    assert!(matches!(&*w.said(), [one] if one.starts_with(told)));
    assert_eq!(e.field("file.attributes"), Some("readonly"));
    assert_eq!(e.field("file.previous.attributes"), Some("none"));
    let what = "passwd was changed: its attributes, from none to readonly";
    assert!(e.message().contains(what), "{}", e.message());
    #[allow(clippy::permissions_set_readonly_false)]
    p.set_readonly(false);
    fs::set_permissions(&at, p).unwrap();
    c.check(&at, &mut w.heard);
    assert!(matches!(&*w.said(), [one] if one.starts_with(told)));

    let few = "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;OW)";
    wardeon_windows::file::set_rights(&at, few).unwrap();
    c.check(&at, &mut w.heard);
    let e = w.heard.events[0].clone();
    assert_eq!(w.said(), ["attributes-modified etc/passwd rights"]);
    let rights = e.field("file.rights").unwrap();
    assert!(
        rights.contains(";;;SY)") && !rights.contains(";;;WD)"),
        "{rights}"
    );
    assert!(e.message().ends_with(rights), "{}", e.message());
    assert!(!e.field("file.owner").unwrap().is_empty());
    c.scan(&mut w.heard);
    assert!(w.said().is_empty());
}

/// `C:\PROGRA~1` in the settings is `C:\Program Files`, or nothing in there
/// would be looked at and nobody told.
#[cfg(windows)]
#[test]
fn a_short_name_in_the_settings_is_the_folder_it_stands_for() {
    use std::os::windows::process::CommandExt;
    let w = World::new("short");
    let folder = w.at("etc/a folder with a long name");
    fs::create_dir(&folder).unwrap();
    let ask = format!("/d /c for %I in (\"{}\") do @echo %~sI", folder.display());
    let said = std::process::Command::new("cmd").raw_arg(ask).output();
    let said = String::from_utf8(said.unwrap().stdout).unwrap();
    let short = PathBuf::from(said.trim());
    // A disk can be told not to give such names.
    if !said.contains('~') {
        return;
    }
    let scope = Scope {
        paths: vec![short.clone(), short.join("none~1")],
        skip: vec![short.join("*")],
    };
    let scope = scope.by_real_names();
    assert_eq!(scope.paths, [folder.clone(), folder.join("none~1")]);
    assert_eq!(scope.skip, [folder.join("*")]);
}

/// A file has one name on Windows whatever capitals somebody writes it with,
/// and it is the one that the file system gave it.
#[cfg(windows)]
#[test]
fn a_file_is_told_of_by_the_name_it_has() {
    let mut w = World::new("name");
    let mut c = w.saved();
    fs::write(w.at("etc/New"), "").unwrap();
    c.check(&w.at("etc/NEW"), &mut w.heard);
    assert_eq!(w.said(), ["created etc/New"]);
    fs::rename(w.at("etc/New"), w.at("etc/x")).unwrap();
    fs::rename(w.at("etc/x"), w.at("etc/nEW")).unwrap();
    c.check(&w.at("etc/New"), &mut w.heard);
    assert_eq!(w.said(), ["deleted etc/New", "created etc/nEW"]);
    assert_eq!(c.scope.place(&w.at("ETC/cron.d")), Place::Inside);
    // Programs that ask for these in the usual way do not find them.
    for name in ["dot.", "space "] {
        let at = wardeon_windows::file::as_it_is(&w.at("etc"));
        fs::write(at.join(name), "").unwrap();
    }
    c.scan(&mut w.heard);
    let mut said: Vec<_> = (w.heard.events.drain(..))
        .filter_map(|e| Some(e.field("file.path")?.rsplit('\\').next()?.to_owned()))
        .collect();
    said.sort();
    assert_eq!(said, ["dot.", "space "]);
    c.scan(&mut w.heard);
    assert!(w.said().is_empty(), "they are still there");
    fs::remove_dir_all(wardeon_windows::file::as_it_is(&w.at("etc"))).unwrap();
}
