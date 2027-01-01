// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What the SSH server is told to do. Its files are read as it reads them
//! itself: what comes first holds, a file may name others, and what follows
//! `Match` is for some only.

use std::collections::HashSet;
use std::io;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};

use super::{At, Setting, in_order};

/// What is told, in lower case, for to the server capitals are the same.
pub(super) const TOLD: &[&str] = &[
    "allowagentforwarding",
    "allowgroups",
    "allowtcpforwarding",
    "allowusers",
    "authenticationmethods",
    "ciphers",
    "clientalivecountmax",
    "clientaliveinterval",
    "disableforwarding",
    "gatewayports",
    "hostbasedauthentication",
    "ignorerhosts",
    "kbdinteractiveauthentication",
    "kexalgorithms",
    "logingracetime",
    "loglevel",
    "macs",
    "maxauthtries",
    "maxsessions",
    "maxstartups",
    "passwordauthentication",
    "permitemptypasswords",
    "permitrootlogin",
    "permituserenvironment",
    "port",
    "pubkeyauthentication",
    "strictmodes",
    "usepam",
    "x11forwarding",
];

/// Of these each line counts and not the first alone.
const ADDED: &[&str] = &["allowgroups", "allowusers", "port"];

/// How deep files may name others, which the server limits too.
const MAX_DEPTH: usize = 8;
/// The most files in all.
const MAX_FILES: usize = 100;

/// A line of them that matters.
struct Line {
    key: String,
    value: Vec<u8>,
    file: PathBuf,
    /// Whom the `Match` above it is about.
    only: Option<Vec<u8>>,
}

struct Files<'a, 'b> {
    at: &'a mut At<'b>,
    read: usize,
    lines: Vec<Line>,
}

/// The word at the start of `text`, perhaps in quotes, and the rest.
fn word(text: &[u8]) -> (&[u8], &[u8]) {
    let text = text.trim_ascii_start();
    if let Some(inner) = text.strip_prefix(b"\"") {
        return super::super::read::split(inner, b'"');
    }
    let end = text.iter().position(u8::is_ascii_whitespace);
    text.split_at(end.unwrap_or(text.len()))
}

/// A line of the file as a name in lower case and what comes after it.
fn split(line: &[u8]) -> Option<(String, &[u8])> {
    let line = line.trim_ascii();
    if line.starts_with(b"#") {
        return None;
    }
    let end = line
        .iter()
        .position(|b| b.is_ascii_whitespace() || *b == b'=')?;
    let (key, rest) = line.split_at(end);
    let rest = rest.trim_ascii_start();
    let rest = rest.strip_prefix(b"=").unwrap_or(rest).trim_ascii_start();
    let key = std::str::from_utf8(key).ok()?;
    Some((key.to_ascii_lowercase(), rest))
}

/// `text` without a remark at its end and without quotes.
fn bare(text: &[u8]) -> Vec<u8> {
    let mut all = Vec::new();
    let mut rest = text;
    loop {
        let (w, more) = word(rest);
        if w.is_empty() || w.starts_with(b"#") {
            return all;
        }
        if !all.is_empty() {
            all.push(b' ');
        }
        all.extend_from_slice(w);
        rest = more;
    }
}

/// The files that `pattern` names. As far as it is used, a star stands for
/// any part of the last name only.
fn named(root: &Path, pattern: &[u8]) -> Vec<PathBuf> {
    let Ok(pattern) = std::str::from_utf8(pattern) else {
        return Vec::new();
    };
    let path = match pattern.strip_prefix('/') {
        Some(from_root) => root.join(from_root),
        None => root.join("etc/ssh").join(pattern),
    };
    let (Some(dir), Some(name)) = (path.parent(), path.file_name().and_then(|n| n.to_str())) else {
        return Vec::new();
    };
    match name.split_once('*') {
        None => vec![path],
        Some((before, after)) => in_order(dir, |n| {
            let long = n.len() >= before.len() + after.len();
            long && !n.starts_with('.') && n.starts_with(before) && n.ends_with(after)
        }),
    }
}

impl Files<'_, '_> {
    fn read(&mut self, file: &Path, only: Option<&[u8]>, depth: usize) -> io::Result<()> {
        self.read += 1;
        if depth > MAX_DEPTH || self.read > MAX_FILES {
            return Ok(());
        }
        // First all of its lines, for the reader has one buffer.
        let mut all = Vec::new();
        self.at.reader.lines(file, |l| {
            all.extend(split(l).map(|(key, rest)| (key, rest.to_vec())));
            ControlFlow::Continue(())
        })?;
        let mut only = only.map(<[u8]>::to_vec);
        for (key, rest) in all {
            match key.as_str() {
                "include" => {
                    for pattern in bare(&rest).split(|b| *b == b' ') {
                        for f in named(self.at.root, pattern) {
                            match self.read(&f, only.as_deref(), depth + 1) {
                                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                                _ => {}
                            }
                        }
                    }
                }
                "match" => {
                    let whom = bare(&rest);
                    only = (!whom.eq_ignore_ascii_case(b"all")).then_some(whom);
                }
                key if TOLD.contains(&key) => self.lines.push(Line {
                    key: key.to_owned(),
                    value: bare(&rest),
                    file: file.to_owned(),
                    only: only.clone(),
                }),
                // What it was called before.
                "challengeresponseauthentication" => self.lines.push(Line {
                    key: "kbdinteractiveauthentication".to_owned(),
                    value: bare(&rest),
                    file: file.to_owned(),
                    only: only.clone(),
                }),
                _ => {}
            }
        }
        Ok(())
    }
}

/// Writes them, if there is such a server.
pub fn write(at: &mut At<'_>) {
    let config = at.root.join("etc/ssh/sshd_config");
    let program = ["usr/sbin/sshd", "usr/bin/sshd"];
    if !program.iter().any(|p| at.root.join(p).exists()) {
        return;
    }
    let mut files = Files {
        at,
        read: 0,
        lines: Vec::new(),
    };
    // Without one it does what it does when it is told nothing.
    let read = files.read(&config, None, 0);
    let unread = read.is_err_and(|e| e.kind() != io::ErrorKind::NotFound);
    let lines = files.lines;
    let called = at.called(&config);
    at.tell(Setting {
        name: "sshd.there",
        value: b"yes",
        file: &called,
        only: b"",
    });
    let mut seen = HashSet::new();
    for l in &lines {
        let first = seen.insert((l.key.as_str(), l.only.as_deref()));
        // One that takes something away from what the server has by itself
        // cannot make it worse.
        if (!first && !ADDED.contains(&l.key.as_str())) || l.value.starts_with(b"-") {
            continue;
        }
        let file = at.called(&l.file);
        at.tell(Setting {
            name: &format!("sshd.{}", l.key),
            value: &l.value,
            file: &file,
            only: l.only.as_deref().unwrap_or_default(),
        });
    }
    // What was not read may say anything of each of them.
    for key in TOLD.iter().filter(|_| unread) {
        at.unread(&format!("sshd.{key}"), &called);
    }
}
