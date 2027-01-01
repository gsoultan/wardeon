// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What runs on this host.

use std::ops::ControlFlow;
use std::path::Path;

use super::PROCESSES;
use super::accounts::Names;
use super::body::Body;
use super::read::{Reader, number, split, words};

const MAX_PROCESSES: usize = 2_000;
/// The most of a program and its arguments.
const MAX_COMMAND: usize = 1024;

/// Ticks a second in which the kernel tells programs when something began.
/// Every Linux since 2.6 has this many.
const TICKS: u64 = 100;
const NANOS: u64 = 1_000_000_000;

/// What the kernel's own threads are started by.
const KTHREADD: u64 = 2;

/// Stands for what is left out.
const HIDDEN: &[u8] = b"***";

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

/// Writes them.
pub fn write(root: &Path, names: &Names, reader: &mut Reader, to: &mut Body) {
    let proc = root.join("proc");
    let boot = started(&proc, reader);
    let mut name = Vec::new();
    let mut command = Vec::new();
    for pid in pids(&proc) {
        let dir = proc.join(pid.to_string());
        // `812 (the name) S 1 812 ...`, and the name may have a bracket.
        let stat = reader.start(&dir.join("stat"));
        let Some(end) = stat.iter().rposition(|b| *b == b')') else {
            // It ended.
            continue;
        };
        let (before, after) = stat.split_at(end);
        name.clear();
        name.extend_from_slice(split(before, b'(').1);
        let (parent, since) = {
            let mut rest = words(after).skip(2);
            (rest.next().and_then(number), rest.nth(17).and_then(number))
        };
        let (parent, since) = (parent.unwrap_or(0), since.unwrap_or(0));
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
        line(reader.start(&dir.join("cmdline")), &mut command);
        let at = boot
            .saturating_mul(NANOS)
            .saturating_add(since.saturating_mul(NANOS / TICKS));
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

/// Whether what follows `name` in a command is not for others to see.
fn secret(name: &[u8]) -> bool {
    const ENDS: &[&[u8]] = &[
        b"access-key",
        b"access_key",
        b"api-key",
        b"api_key",
        b"apikey",
        b"passphrase",
        b"passwd",
        b"password",
        b"secret",
        b"secret-key",
        b"secret_key",
        b"secretkey",
        b"token",
    ];
    // These end other words too, such as `--bypass`.
    const WORDS: &[&[u8]] = &[b"pass", b"pwd"];
    let before = |end: &[u8]| {
        let (before, last) = name.split_at_checked(name.len().checked_sub(end.len())?)?;
        last.eq_ignore_ascii_case(end).then_some(before)
    };
    let word = |w: &&[u8]| {
        let before = before(w)?;
        (!before.last().is_some_and(u8::is_ascii_alphabetic)).then_some(())
    };
    ENDS.iter().any(|e| before(e).is_some()) || WORDS.iter().any(|w| word(w).is_some())
}

/// Writes a program with its arguments, which zero bytes end, as one line.
/// What looks like a password or a key is left out: whoever may look at the
/// inventory need not know those of every host.
fn line(arguments: &[u8], to: &mut Vec<u8>) {
    let mut hide = false;
    for (i, a) in arguments.split(|b| *b == 0).enumerate() {
        if to.len() >= MAX_COMMAND {
            break;
        }
        if i > 0 {
            to.push(b' ');
        }
        if std::mem::take(&mut hide) && !a.starts_with(b"-") {
            to.extend_from_slice(HIDDEN);
            continue;
        }
        let at = a.iter().position(|b| matches!(b, b'=' | b':'));
        let (name, value) = a.split_at(at.unwrap_or(a.len()));
        if !value.is_empty() && secret(name) {
            to.extend_from_slice(name);
            to.extend(value.first());
            to.extend_from_slice(HIDDEN);
            continue;
        }
        hide = value.is_empty() && a.starts_with(b"-") && secret(name);
        without_user(a, to);
    }
    // A program may write what it likes there, and some fill it with spaces.
    to.truncate(MAX_COMMAND);
    to.truncate(to.trim_ascii_end().len());
}

/// Writes `text` without the password in `https://user:password@host`.
fn without_user(text: &[u8], to: &mut Vec<u8>) {
    let scheme = text.windows(3).position(|w| w == b"://").map(|i| i + 3);
    let (start, rest) = text.split_at(scheme.unwrap_or(0));
    let host = rest
        .split(|b| matches!(b, b'/' | b'?' | b'#'))
        .next()
        .unwrap_or_default();
    let at = host.iter().rposition(|b| *b == b'@');
    let user = at.and_then(|at| host.get(..at)).unwrap_or_default();
    if scheme.is_none() || !user.contains(&b':') {
        to.extend_from_slice(text);
        return;
    }
    to.extend_from_slice(start);
    to.extend_from_slice(split(user, b':').0);
    to.push(b':');
    to.extend_from_slice(HIDDEN);
    to.extend_from_slice(rest.get(user.len()..).unwrap_or_default());
}
