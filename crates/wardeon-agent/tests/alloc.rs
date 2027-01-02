// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Once warm, reading a line from a file or the journal and adding it to a
//! batch allocates nothing, and neither does finding out how a file changed
//! and saying so, or that nothing in the registry has. Counted with a global allocator, which is the only unsafe
//! code in the workspace and exists only in this test.

#![allow(
    unsafe_code,
    missing_docs,
    clippy::unwrap_used,
    clippy::indexing_slicing
)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use std::io::Write;
use std::path::{Path, PathBuf};

use wardeon_agent::integrity::{Checker, Host, Scope};
use wardeon_agent::journal::Reader;
#[cfg(windows)]
use wardeon_agent::registry::ThisHost;
use wardeon_agent::registry::{self, USUAL};
use wardeon_agent::tail::{Start, Tail};
#[cfg(target_os = "linux")]
use wardeon_agent::watch::Watch;
use wardeon_core::wire::Batch;
use wardeon_core::{Event, Limits};
use wardeon_core::{audit, winlog};

struct Counting;

// Per thread, so tests running side by side do not count each other.
thread_local! {
    static ALLOCS: Cell<u64> = const { Cell::new(0) };
    static ON: Cell<bool> = const { Cell::new(false) };
}

fn count() {
    if ON.get() {
        ALLOCS.set(ALLOCS.get() + 1);
    }
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        count();
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { System.dealloc(p, l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        count();
        unsafe { System.realloc(p, l, n) }
    }
}

#[global_allocator]
static A: Counting = Counting;

/// Runs `f` a few times to warm up, then counts what 100 more runs allocate.
fn allocs(mut f: impl FnMut(usize)) -> u64 {
    for i in 0..5 {
        f(i);
    }
    ALLOCS.set(0);
    ON.set(true);
    for i in 5..105 {
        f(i);
    }
    ON.set(false);
    ALLOCS.get()
}

#[test]
fn following_a_file_allocates_nothing_per_line() {
    let dir = std::env::temp_dir().join(format!("wardeon-alloc-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join("auth.log");
    let mut file = std::fs::File::create(&path).unwrap();
    let mut tail = Tail::new(&path, 16 * 1024, Start::End, None);
    let mut event = Event::new(0, "", Limits::DEFAULT);
    let mut batch = Batch::new();
    let label = path.to_string_lossy().into_owned();
    // The lines are written before counting starts: the count is the
    // agent's, not the test's.
    let line = b"Dec 28 11:00:00 web-01 sshd[812]: Failed password for root from 203.0.113.7 port 52144 ssh2\n";
    // Opened before the first lines, so it starts at their beginning.
    tail.poll(|_, _| true).unwrap();
    let mut lines = 0usize;
    let n = allocs(|_| {
        ON.set(false);
        for _ in 0..100 {
            file.write_all(line).unwrap();
        }
        ON.set(true);
        assert!(tail.changed());
        batch.clear("web-01");
        tail.poll(|l, cut| {
            wardeon_agent::line::build(&mut event, "web-01", &label, l, cut);
            batch.push(&event);
            lines += 1;
            true
        })
        .unwrap();
    });
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(n, 0, "following a file allocated {n} times");
    assert_eq!(lines, 105 * 100);
}

/// Elsewhere it asks each file how long it is, which is in the test above.
#[cfg(target_os = "linux")]
#[test]
fn waiting_for_a_line_allocates_nothing() {
    let dir = std::env::temp_dir().join(format!("wardeon-alloc-watch-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join("auth.log");
    let mut file = std::fs::File::create(&path).unwrap();
    let n = kinetio::block_on(async {
        let mut watch = Watch::new(std::slice::from_ref(&path));
        for i in 0..105 {
            // Counted once warm. The task runs on this thread.
            ON.set(i >= 5);
            // Now and then it looks at what is there, too.
            if i % 10 == 0 {
                watch.look();
            }
            while watch.take(0) {}
            file.write_all(b"line\n").unwrap();
            watch.changed().await;
            assert!(watch.any());
        }
        ON.set(false);
        ALLOCS.get()
    });
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(n, 0, "waiting for 100 lines allocated {n} times");
}

#[test]
fn reading_the_journal_allocates_nothing_per_entry() {
    let mut input = Vec::new();
    for i in 0..10_000 {
        input.extend_from_slice(
            format!(
                "__CURSOR=s=abc;i={i}\n__REALTIME_TIMESTAMP=1767000000000001\nPRIORITY=3\n\
                 _HOSTNAME=web-01\nSYSLOG_IDENTIFIER=sshd\n_PID=812\n\
                 MESSAGE=Failed password for root from 203.0.113.7 port 52144 ssh2\n\n"
            )
            .as_bytes(),
        );
    }
    let mut reader = Reader::new(&input[..], 16 * 1024, Limits::DEFAULT);
    let mut batch = Batch::new();
    let mut entries = 0usize;
    let n = allocs(|_| {
        batch.clear("web-01");
        for _ in 0..90 {
            if let Some((e, _cursor)) = reader.next_entry().unwrap() {
                batch.push(e);
                entries += 1;
            }
        }
    });
    assert_eq!(n, 0, "reading the journal allocated {n} times");
    assert_eq!(entries, 105 * 90);
}

#[test]
fn reading_what_a_container_writes_allocates_nothing() {
    use wardeon_agent::container_logs::Container;
    let lines = [
        r#"{"log":"GET \"/\" 200\n","stream":"stdout","time":"2027-01-02T07:30:00.5Z"}"#,
        r#"{"log":"a part of a long","stream":"stderr","time":"2027-01-02T07:30:00.5Z"}"#,
        r#"{"log":" one\n","stream":"stderr","time":"2027-01-02T07:30:00.5Z"}"#,
        r#"{"log":"one that is \"cut"#,
    ];
    let mut c = Container::default();
    let mut event = Event::new(0, "", Limits::DEFAULT);
    let n = allocs(|_| {
        for (i, l) in lines.iter().enumerate() {
            let told = c.line(&mut event, "web-01", l.as_bytes(), i == 3);
            assert_eq!(told, i != 2, "{l}");
        }
    });
    assert_eq!(n, 0, "reading what a container writes allocated {n} times");
}

/// What is run in a container may come every second.
#[cfg(unix)]
#[test]
fn saying_what_docker_does_allocates_nothing() {
    use wardeon_agent::containers::{Ask, Teller};
    struct Once(Cell<u32>);
    impl Ask for Once {
        fn ask(&self, _: &str) -> Option<String> {
            self.0.set(self.0.get() + 1);
            Some(r#"{"Config":{"Healthcheck":{"Test":["CMD","true"]}}}"#.into())
        }
    }
    let docker = Once(Cell::new(0));
    let event = |run: &str| {
        format!(
            r#"{{"Type":"container","Action":"exec_start: {run}","Actor":{{"ID":"7db2","Attributes":{{"image":"shop:4","name":"shop"}}}},"timeNano":7}}"#
        )
    };
    let (known, other) = (event("true "), event("php artisan schedule:run"));
    let mut teller = Teller::default();
    let mut entries = Vec::new();
    for _ in 0..105 {
        let said = teller.tell(&other, 0, &docker).unwrap();
        entries.extend_from_slice(b"__CURSOR=c\nSYSLOG_IDENTIFIER=wardeon-docker\n_UID=0\n");
        entries.extend_from_slice(b"_SYSTEMD_UNIT=wardeon-agent-containers.service\nMESSAGE=");
        entries.extend_from_slice(said.as_bytes());
        entries.push(b'\n');
    }
    let mut reader = Reader::new(&entries[..], 16 * 1024, Limits::DEFAULT);
    let n = allocs(|_| {
        assert!(teller.tell(&known, 0, &docker).is_none());
        assert!(teller.tell(&other, 0, &docker).is_some());
        let (e, _) = reader.next_entry().unwrap().unwrap();
        assert_eq!(e.source(), "wardeon.docker");
    });
    assert_eq!(n, 0, "saying what Docker does allocated {n} times");
    assert_eq!(docker.0.get(), 1);
}

#[test]
fn reading_the_audit_of_linux_allocates_nothing() {
    let mut text = String::new();
    for i in 0..20 {
        let id = format!("msg=audit(1798852887.405:{i})");
        for line in [
            format!(
                "type=SYSCALL {id}: arch=c000003e syscall=59 success=yes exit=0 ppid=2952 pid=3167 \
                 auid=1000 uid=0 tty=pts1 ses=26 comm=\"bash\" exe=\"/usr/bin/bash\" \
                 key=\"wardeon-command\"\u{1d}SYSCALL=execve AUID=\"eve\" UID=\"root\""
            ),
            format!("type=EXECVE {id}: argc=3 a0=\"bash\" a1=\"-c\" a2=6563686F20226122"),
            format!("type=CWD {id}: cwd=\"/home/eve\""),
            format!("type=PATH {id}: item=0 name=\"/usr/bin/bash\" nametype=NORMAL"),
            format!("type=PROCTITLE {id}: proctitle=62617368002D63"),
            format!(
                "type=USER_LOGIN msg=audit(1798852887.406:9{i}): pid=1 uid=0 auid=1000 ses=3 \
                 msg='op=login acct=\"eve\" addr=203.0.113.7 terminal=ssh res=failed'"
            ),
        ] {
            text.push_str(&line);
            text.push('\n');
        }
    }
    let mut reader = audit::Reader::new("web-01", &[], Limits::DEFAULT);
    let mut batch = Batch::new();
    let mut read = 0usize;
    let n = allocs(|_| {
        batch.clear("web-01");
        for line in text.lines() {
            reader.line(line.as_bytes(), false, |e| {
                batch.push(e);
                read += 1;
            });
        }
    });
    assert_eq!(n, 0, "reading the audit allocated {n} times");
    assert_eq!(read, 105 * 40);
}

#[test]
fn reading_an_event_of_windows_allocates_nothing() {
    let xml = |id: u32, data: &str| {
        format!(
            "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>\
             <Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>{id}</EventID>\
             <Level>0</Level><Keywords>0x8020000000000000</Keywords>\
             <TimeCreated SystemTime='2026-12-29T12:00:01.1234567Z'/>\
             <EventRecordID>229977</EventRecordID><Channel>Security</Channel>\
             <Computer>dc01.corp.local</Computer><Security/></System>\
             <EventData>{data}</EventData></Event>"
        )
    };
    let events = [
        xml(
            4688,
            "<Data Name='SubjectUserName'>eve</Data><Data Name='NewProcessId'>0x1f0c</Data>\
             <Data Name='NewProcessName'>C:\\Windows\\System32\\cmd.exe</Data>\
             <Data Name='CommandLine'>cmd /c &quot;whoami &amp; hostname&quot;</Data>",
        ),
        xml(
            4625,
            "<Data Name='TargetUserName'>eve</Data><Data Name='IpAddress'>203.0.113.7</Data>\
             <Data Name='SubStatus'>0xc000006a</Data><Data Name='LogonType'>3</Data>",
        ),
        // One with no sentence, and one with values that have no name.
        xml(1, "<Data Name='A'>1</Data><Data Name='B'>2</Data>"),
        xml(2, "<Data>one</Data><Data>two</Data>"),
    ];
    let mut reader = winlog::Reader::new(Limits::DEFAULT);
    let mut batch = Batch::new();
    let mut read = 0usize;
    let n = allocs(|_| {
        batch.clear("dc01");
        for xml in &events {
            let (event, _) = reader.read(xml).unwrap();
            batch.push(event);
            read += 1;
        }
    });
    assert_eq!(n, 0, "reading events allocated {n} times");
    assert_eq!(read, 105 * events.len());
}

/// Puts what a [`Checker`] says into a batch.
struct Told(Batch, Vec<String>);

impl Host for Told {
    fn watch(&mut self, _: &Path) {}
    fn send(&mut self, event: &Event) {
        self.0.push(event);
        ON.set(false);
        self.1.push(event.message().to_owned());
        ON.set(true);
    }
    fn rest(&mut self) {}
}

#[test]
fn looking_at_a_file_and_saying_how_it_changed_allocates_nothing() {
    let dir = std::env::temp_dir().join(format!("wardeon-alloc-files-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let scope = Scope {
        paths: vec![dir.clone()],
        skip: vec![PathBuf::from("/etc/mtab")],
    }
    .by_real_names();
    // By the name it has there: a test's folder may be given by a short one.
    let files = ["passwd", "group"].map(|f| scope.paths[0].join(f));
    for f in &files {
        std::fs::write(f, "root").unwrap();
    }
    let mut checker = Checker::new("web-01", scope, None).unwrap();
    let mut told = Told(Batch::new(), Vec::new());
    checker.scan(&mut told);
    told.1.clear();
    let n = allocs(|i| {
        ON.set(false);
        std::fs::write(&files[0], b"x".repeat(i * 1000)).unwrap();
        ON.set(true);
        told.0.clear("web-01");
        for f in &files {
            checker.check(f, &mut told);
        }
    });
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(n, 0, "looking at files allocated {n} times");
    assert!(
        told.1.iter().all(|m| m.contains("passwd was changed")),
        "{:?}",
        told.1
    );
    assert_eq!(told.1.len(), 105, "{:?}", told.1);
}

/// A registry with some services in it that never change.
#[cfg(not(windows))]
#[derive(Default)]
struct ThisHost(String);

#[cfg(not(windows))]
impl registry::Source for ThisHost {
    fn keys(&mut self, key: &str, each: &mut registry::EachKey<'_>) -> std::io::Result<()> {
        use std::fmt::Write as _;
        if key == "HKU" {
            each("S-1-5-21-1-2-3-1001");
        } else if key.ends_with("Services") {
            for i in 0..500 {
                self.0.clear();
                write!(self.0, "service {i}").unwrap();
                each(&self.0);
            }
        }
        Ok(())
    }

    fn values(
        &mut self,
        _: &str,
        names: &[String],
        each: &mut registry::EachValue<'_>,
    ) -> std::io::Result<()> {
        for name in names {
            each(name, 1, b"C\0:\0", 4);
            each("number", 4, &[1, 2, 3, 4], 4);
            each("binary", 3, &[0; 100], 100);
        }
        Ok(())
    }
}

/// Programs write to the registry all the time, and then it is looked at.
#[test]
fn looking_at_a_registry_that_is_what_it_was_allocates_nothing() {
    let scope = registry::Scope {
        paths: USUAL.iter().map(|p| p.parse().unwrap()).collect(),
        skip: Vec::new(),
    };
    let mut checker = registry::Checker::new("web-01", scope, None).unwrap();
    let (mut host, mut told) = (ThisHost::default(), 0);
    // On a real host something may change meanwhile, and not each time.
    let each = (0..20).map(|_| {
        ALLOCS.set(0);
        ON.set(true);
        for area in registry::Area::ALL {
            checker.look(area, &mut host, &mut |_| told += 1);
        }
        ON.set(false);
        ALLOCS.get()
    });
    let least = each.min().unwrap();
    println!("{} values, {told} told, {least} allocations", checker.len());
    assert_eq!(least, 0);
    assert!(checker.len() > if cfg!(windows) { 20 } else { 1000 });
}
