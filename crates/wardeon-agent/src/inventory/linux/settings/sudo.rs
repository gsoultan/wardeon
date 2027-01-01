// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Who may become root without being asked for a password.

use std::io;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};

use super::super::read::{split, words};
use super::{At, Setting, in_order};

/// How deep files may name others.
const MAX_DEPTH: usize = 8;
const MAX_FILES: usize = 100;

/// The names `sudo` reads in a folder: none with a dot, and no copy of an
/// editor.
fn is_read(name: &str) -> bool {
    !name.contains('.') && !name.ends_with('~')
}

/// The files that `line` has read too, if it does.
fn includes(root: &Path, line: &[u8]) -> Option<Vec<PathBuf>> {
    let rest = line.strip_prefix(b"@").or(line.strip_prefix(b"#"))?;
    let mut words = words(rest);
    let (what, path) = (words.next()?, words.next()?);
    let path = std::str::from_utf8(path).ok()?.trim_matches('"');
    let path = match path.strip_prefix('/') {
        Some(from_root) => root.join(from_root),
        None => root.join("etc").join(path),
    };
    match what {
        b"include" => Some(vec![path]),
        b"includedir" => Some(in_order(&path, is_read)),
        _ => None,
    }
}

/// Whether `name` is among the settings of a `Defaults` line.
fn is_set(line: &[u8], name: &[u8]) -> bool {
    line.split(|b| *b == b',')
        .flat_map(words)
        .any(|w| split(w, b'=').0 == name)
}

fn read(at: &mut At<'_>, file: &Path, left: &mut usize, depth: usize) -> io::Result<()> {
    if depth > MAX_DEPTH || *left == 0 {
        return Ok(());
    }
    *left -= 1;
    let mut all: Vec<Vec<u8>> = Vec::new();
    let mut goes_on = false;
    at.reader.lines(file, |l| {
        let line = l.trim_ascii();
        let (line, more) = match line.strip_suffix(b"\\") {
            Some(l) => (l, true),
            None => (line, false),
        };
        match all.last_mut().filter(|_| goes_on) {
            Some(last) => last.extend_from_slice(line),
            None if !line.is_empty() => all.push(line.to_vec()),
            None => {}
        }
        goes_on = more;
        ControlFlow::Continue(())
    })?;
    let called = at.called(file);
    for line in &all {
        if let Some(others) = includes(at.root, line) {
            for f in others {
                match read(at, &f, left, depth + 1) {
                    Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                    _ => {}
                }
            }
            continue;
        }
        if line.starts_with(b"#") {
            continue;
        }
        let mut tell = |name, value, only| {
            at.tell(Setting {
                name,
                value,
                file: &called,
                only,
            });
        };
        let who = words(line).next().unwrap_or_default();
        if who.starts_with(b"Defaults") {
            if is_set(line, b"!authenticate") {
                tell("sudo.no-password", b"yes", who);
            }
            for (option, name) in [(&b"logfile"[..], "sudo.logfile"), (b"use_pty", "sudo.pty")] {
                if is_set(line, option) {
                    tell(name, b"yes", b"");
                }
            }
            if is_set(line, b"!use_pty") {
                tell("sudo.pty", b"no", b"");
            }
            continue;
        }
        let asks_nobody = line.windows(8).any(|w| w == b"NOPASSWD");
        if asks_nobody && !who.ends_with(b"_Alias") {
            tell("sudo.no-password", b"yes", who);
        }
    }
    Ok(())
}

/// Writes it, if there is `sudo`.
pub fn write(at: &mut At<'_>) {
    let file = at.root.join("etc/sudoers");
    let called = at.called(&file);
    let read = read(at, &file, &mut { MAX_FILES }, 0);
    if matches!(&read, Err(e) if e.kind() == io::ErrorKind::NotFound) {
        return;
    }
    at.tell(Setting {
        name: "sudo.there",
        value: b"yes",
        file: &called,
        only: b"",
    });
    if read.is_err() {
        for name in ["sudo.no-password", "sudo.logfile", "sudo.pty"] {
            at.unread(name, &called);
        }
    }
}
