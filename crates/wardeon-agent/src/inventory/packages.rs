// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What is installed on this host. Debian and Ubuntu keep that in a text file,
//! which is read here. The others keep it in a database that `rpm` has changed
//! three times, so it is asked.

use std::io::{self, Read as _};
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, UNIX_EPOCH};

use super::PACKAGES;
use super::body::Body;
use super::read::{Reader, Stamp, number, split, words};

const MAX_PACKAGES: usize = 10_000;

/// Where `dpkg` says what it installed.
const DPKG: &str = "var/lib/dpkg/status";

/// Where `rpm` does, on one system or another.
const RPM: &[&str] = &[
    "var/lib/rpm/rpmdb.sqlite",
    "var/lib/rpm/Packages",
    "var/lib/rpm/Packages.db",
    "usr/lib/sysimage/rpm/rpmdb.sqlite",
    "usr/lib/sysimage/rpm/Packages.db",
];

/// What `rpm` is asked for each package.
const QUERY: &str = "%{NAME}\\t%|EPOCH?{%{EPOCH}:}|%{VERSION}-%{RELEASE}\\t%{ARCH}\\t%{VENDOR}\\t\
                     %{SOURCERPM}\\t%{INSTALLTIME}\\n";
/// How long it may take. It takes a second.
const PATIENCE: Duration = Duration::from_secs(60);
/// The most it may say.
const MAX_ANSWER: u64 = 8 << 20;

const NANOS: u64 = 1_000_000_000;

/// Tells one state of what is installed from the next.
pub fn stamp(root: &Path) -> [Stamp; 1 + RPM.len()] {
    let mut all = [Stamp::default(); 1 + RPM.len()];
    for (stamp, path) in all.iter_mut().zip([DPKG].iter().chain(RPM)) {
        *stamp = Stamp::of(&root.join(path));
    }
    all
}

/// Writes all of it.
///
/// # Errors
/// If part of it could not be read. What was written is then not all.
pub fn write(root: &Path, reader: &mut Reader, to: &mut Body) -> io::Result<()> {
    if let Err(e) = debian(root, reader, to)
        && e.kind() != io::ErrorKind::NotFound
    {
        return Err(e);
    }
    if RPM.iter().any(|p| root.join(p).exists()) {
        rpm(&root.join("usr/bin/rpm"), to)?;
    }
    Ok(())
}

/// What the file says of one package.
#[derive(Default)]
struct Entry {
    name: Vec<u8>,
    version: Vec<u8>,
    architecture: Vec<u8>,
    vendor: Vec<u8>,
    source: Vec<u8>,
    installed: bool,
}

impl Entry {
    fn clear(&mut self) {
        for text in [
            &mut self.name,
            &mut self.version,
            &mut self.architecture,
            &mut self.vendor,
            &mut self.source,
        ] {
            text.clear();
        }
        self.installed = false;
    }

    fn line(&mut self, line: &[u8]) {
        let (key, value) = split(line, b':');
        let value = value.trim_ascii();
        let to = match key {
            b"Package" => &mut self.name,
            b"Version" => &mut self.version,
            b"Architecture" => &mut self.architecture,
            // `Ubuntu Developers <ubuntu-devel@lists.ubuntu.com>`, and
            // `glibc (2.39-0ubuntu8)` where its version is another one.
            b"Maintainer" => return set(&mut self.vendor, split(value, b'<').0),
            b"Source" => return set(&mut self.source, split(value, b'(').0),
            b"Status" => {
                let state = words(value).nth(2).unwrap_or_default();
                // Of a package that was removed its settings may be left.
                self.installed = !matches!(state, b"not-installed" | b"config-files");
                return;
            }
            _ => return,
        };
        set(to, value);
    }

    /// Writes it, and makes room for the next.
    fn end(&mut self, info: &Path, path: &mut PathBuf, to: &mut Body) {
        if self.installed && !self.name.is_empty() {
            let when = installed(info, path, &self.name, &self.architecture);
            to.item(PACKAGES, MAX_PACKAGES, |p| {
                p.text(1, &self.name);
                p.text(2, &self.version);
                p.text(3, &self.architecture);
                p.text(4, &self.vendor);
                p.text(5, &self.source);
                p.text(6, b"deb");
                p.number(7, when);
            });
        }
        self.clear();
    }
}

fn set(to: &mut Vec<u8>, value: &[u8]) {
    to.clear();
    to.extend_from_slice(value.trim_ascii());
}

/// When a package was installed or updated: then `dpkg` wrote the list of its
/// files. One that may be there for two processors has both in the name.
fn installed(info: &Path, path: &mut PathBuf, name: &[u8], architecture: &[u8]) -> u64 {
    let (Ok(name), Ok(architecture)) =
        (std::str::from_utf8(name), std::str::from_utf8(architecture))
    else {
        return 0;
    };
    if name.contains('/') || architecture.contains('/') {
        return 0;
    }
    let mut changed = |parts: [&str; 4]| {
        path.clear();
        path.push(info);
        path.push("");
        for p in parts {
            path.as_mut_os_string().push(p);
        }
        std::fs::metadata(&path).and_then(|m| m.modified()).ok()
    };
    changed([name, ".list", "", ""])
        .or_else(|| changed([name, ":", architecture, ".list"]))
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_secs() * NANOS)
}

fn debian(root: &Path, reader: &mut Reader, to: &mut Body) -> io::Result<()> {
    let info = root.join("var/lib/dpkg/info");
    let (mut entry, mut path) = (Entry::default(), PathBuf::new());
    reader.lines(&root.join(DPKG), |l| {
        if l.is_empty() {
            entry.end(&info, &mut path, to);
        } else if !l.starts_with(b" ") {
            entry.line(l);
        }
        ControlFlow::Continue(())
    })?;
    entry.end(&info, &mut path, to);
    Ok(())
}

/// Asks `program` what is installed.
fn rpm(program: &Path, to: &mut Body) -> io::Result<()> {
    let mut child = Command::new(program)
        .args(["-qa", "--queryformat", QUERY])
        .env_clear()
        .env("LC_ALL", "C.UTF-8")
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let out = child.stdout.take();
    let (done, waiting) = mpsc::channel::<()>();
    let (text, ended) = std::thread::scope(|s| {
        // Or a program that hangs would keep this thread for good.
        let ended = s.spawn(move || {
            if waiting.recv_timeout(PATIENCE).is_err() {
                let _ = child.kill();
            }
            child.wait()
        });
        let mut text = Vec::new();
        let read = out.map_or(Ok(0), |o| o.take(MAX_ANSWER).read_to_end(&mut text));
        let _ = done.send(());
        (read.map(|_| text), ended.join())
    });
    let ended = ended.unwrap_or_else(|_| Err(io::Error::other("nobody waited for it")))?;
    if !ended.success() {
        return Err(io::Error::other(format!("{}: {ended}", program.display())));
    }
    for line in text?.split(|b| *b == b'\n') {
        answer(line, to);
    }
    Ok(())
}

/// Writes what `rpm` said of one package.
fn answer(line: &[u8], to: &mut Body) {
    let mut parts = line.split(|b| *b == b'\t');
    let mut next = || match parts.next().unwrap_or_default() {
        b"(none)" => b"",
        text => text,
    };
    let (name, version, architecture) = (next(), next(), next());
    let (vendor, source, when) = (next(), next(), next());
    // It keeps the keys it trusts as if they were packages.
    if name.is_empty() || name == b"gpg-pubkey" {
        return;
    }
    to.item(PACKAGES, MAX_PACKAGES, |p| {
        p.text(1, name);
        p.text(2, version);
        p.text(3, architecture);
        p.text(4, vendor);
        p.text(5, from_file(source));
        p.text(6, b"rpm");
        p.number(7, number(when).unwrap_or(0).saturating_mul(NANOS));
    });
}

/// The name of the package in `bash-5.1.8-6.el9.src.rpm`.
fn from_file(file: &[u8]) -> &[u8] {
    let mut dashes = file.iter().enumerate().rev().filter(|(_, b)| **b == b'-');
    let end = dashes.nth(1).map_or(0, |(i, _)| i);
    file.get(..end).unwrap_or_default()
}
