// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What runs on this host.

use std::ops::ControlFlow;
use std::path::Path;

use super::PROCESSES;
use super::accounts::Names;
use super::body::Body;
use super::command;
use super::read::{Reader, number, split, words};

const MAX_PROCESSES: usize = 2_000;

/// Ticks a second in which the kernel tells programs when something began.
/// Every Linux since 2.6 has this many.
const TICKS: u64 = 100;
const NANOS: u64 = 1_000_000_000;

/// What the kernel's own threads are started by.
const KTHREADD: u64 = 2;

/// The numbers of all processes, the oldest first as a rule.
pub fn pids(proc: &Path) -> Vec<u64> {
    let mut all: Vec<u64> = std::fs::read_dir(proc)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| number(e.file_name().as_encoded_bytes()))
        .collect();
    all.sort_unstable();
    all
}

/// When this host was started, in seconds since 1970.
pub fn started(proc: &Path, reader: &mut Reader) -> u64 {
    let mut at = 0;
    let _ = reader.lines(&proc.join("stat"), |l| match l.strip_prefix(b"btime ") {
        Some(t) => {
            at = number(t).unwrap_or(0);
            ControlFlow::Break(())
        }
        None => ControlFlow::Continue(()),
    });
    at
}

/// What the kernel says of a process in one line.
struct Stat {
    parent: u64,
    /// When it began, in ticks since the host did.
    since: u64,
    /// It ended, and nobody has asked yet how.
    dead: bool,
}

impl Stat {
    /// The line in the folder `dir` of a process, and its `name`. `None` if
    /// there is no such process.
    fn read(dir: &Path, reader: &mut Reader, name: &mut Vec<u8>) -> Option<Stat> {
        // `812 (the name) S 1 812 ...`, and the name may have a bracket.
        let stat = reader.start(&dir.join("stat"));
        let end = stat.iter().rposition(|b| *b == b')')?;
        let (before, after) = stat.split_at(end);
        name.clear();
        name.extend_from_slice(split(before, b'(').1);
        let mut rest = words(after).skip(1);
        let state = rest.next();
        let parent = rest.next().and_then(number);
        let since = rest.nth(17).and_then(number);
        Some(Stat {
            parent: parent.unwrap_or(0),
            since: since.unwrap_or(0),
            dead: matches!(state, Some(b"Z" | b"X")),
        })
    }
}

/// When something began `since` ticks after the host did at `boot`, in
/// nanoseconds since 1970.
fn began(boot: u64, since: u64) -> u64 {
    boot.saturating_mul(NANOS)
        .saturating_add(since.saturating_mul(NANOS / TICKS))
}

/// A process.
#[derive(Clone, Debug)]
pub struct Running {
    /// What the kernel calls it.
    pub name: String,
    /// When it began, in nanoseconds since 1970.
    pub started: i64,
    /// Whether it is one of the kernel's own.
    pub kernel: bool,
    /// Whether it has ended, and only its number is left.
    pub dead: bool,
}

/// The process `pid` of the host whose files are below `root`.
#[must_use]
pub fn running(root: &Path, pid: u32) -> Option<Running> {
    let (proc, mut reader, mut name) = (root.join("proc"), Reader::default(), Vec::new());
    let stat = Stat::read(&proc.join(pid.to_string()), &mut reader, &mut name)?;
    let started = began(started(&proc, &mut reader), stat.since);
    Some(Running {
        name: String::from_utf8_lossy(&name).into_owned(),
        started: i64::try_from(started).unwrap_or(i64::MAX),
        kernel: u64::from(pid) == KTHREADD || stat.parent == KTHREADD,
        dead: stat.dead,
    })
}

/// Writes them.
pub fn write(root: &Path, names: &Names, reader: &mut Reader, to: &mut Body) {
    let proc = root.join("proc");
    let boot = started(&proc, reader);
    let mut name = Vec::new();
    let mut command = Vec::new();
    for pid in pids(&proc) {
        let dir = proc.join(pid.to_string());
        let Some(stat) = Stat::read(&dir, reader, &mut name) else {
            // It ended.
            continue;
        };
        let (parent, since) = (stat.parent, stat.since);
        if pid == KTHREADD || parent == KTHREADD {
            continue;
        }
        let mut user = None;
        let _ = reader.lines(&dir.join("status"), |l| match l.strip_prefix(b"Uid:") {
            Some(ids) => {
                user = words(ids).next().and_then(number);
                ControlFlow::Break(())
            }
            None => ControlFlow::Continue(()),
        });
        let Some(user) = user else { continue };
        command.clear();
        // Each ends with a zero.
        let arguments = reader.start(&dir.join("cmdline")).split(|b| *b == 0);
        command::line(arguments, b"-", &mut command);
        let at = began(boot, since);
        to.item(PROCESSES, MAX_PROCESSES, |p| {
            p.number(1, pid);
            p.number(2, parent);
            p.text(3, &name);
            p.text(4, &names.of(user));
            p.text(5, &command);
            p.number(6, if since == 0 { 0 } else { at });
        });
    }
}
