// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What is asked of a new password, and what happens when wrong ones are
//! tried.

use std::ops::ControlFlow;
use std::path::PathBuf;

use super::super::read::{split, words};
use super::{At, Setting, in_order};

/// The files that say what is done at a sign-in and when a password changes,
/// as Debian and as Red Hat call them, and SUSE.
const STACKS: &[&str] = &[
    "common-auth",
    "common-auth-pc",
    "common-password",
    "common-password-pc",
    "password-auth",
    "system-auth",
];

/// The modules that matter, and what they are told as.
pub(super) const MODULES: &[(&str, &str)] = &[
    ("pam_pwquality.so", "password.quality"),
    ("pam_passwdqc.so", "password.quality"),
    ("pam_cracklib.so", "password.quality"),
    ("pam_pwhistory.so", "password.history"),
    ("pam_faillock.so", "login.lockout"),
    ("pam_tally2.so", "login.lockout"),
];

/// What of their options and files is told.
pub(super) const OPTIONS: &[(&str, &str)] = &[
    ("minlen", "password.quality.minlen"),
    ("minclass", "password.quality.minclass"),
    ("dictcheck", "password.quality.dictcheck"),
    ("deny", "login.lockout.deny"),
    ("unlock_time", "login.lockout.seconds"),
];

fn option(key: &[u8]) -> Option<&'static str> {
    let found = OPTIONS.iter().find(|(o, _)| o.as_bytes() == key);
    found.map(|(_, name)| *name)
}

struct Found {
    name: &'static str,
    value: Vec<u8>,
    file: PathBuf,
}

/// Keeps `value` in place of what there was: what comes later holds.
fn keep(all: &mut Vec<Found>, name: &'static str, value: &[u8], file: &std::path::Path) {
    all.retain(|f| f.name != name);
    all.push(Found {
        name,
        value: value.to_vec(),
        file: file.to_owned(),
    });
}

pub fn write(at: &mut At<'_>) {
    let mut all: Vec<Found> = Vec::new();
    // The files of these modules, and then the options given to them, which
    // stand above the files.
    let security = at.root.join("etc/security");
    let mut files = in_order(&security.join("pwquality.conf.d"), |n| n.ends_with(".conf"));
    files.extend(["pwquality.conf", "faillock.conf"].map(|f| security.join(f)));
    for f in &files {
        let _ = at.reader.lines(f, |l| {
            let (key, value) = split(split(l, b'#').0, b'=');
            if let Some(name) = option(key.trim_ascii()) {
                keep(&mut all, name, value.trim_ascii(), f);
            }
            ControlFlow::Continue(())
        });
    }
    for stack in STACKS {
        let path = at.root.join("etc/pam.d").join(stack);
        let _ = at.reader.lines(&path, |l| {
            let line = split(l, b'#').0;
            let module = |w: &[u8]| {
                let file = w.rsplit(|b| *b == b'/').next().unwrap_or_default();
                MODULES.iter().find(|(m, _)| m.as_bytes() == file)
            };
            let Some((module, name)) = words(line).find_map(module) else {
                return ControlFlow::Continue(());
            };
            let module = module.trim_end_matches(".so");
            keep(&mut all, name, module.as_bytes(), &path);
            for w in words(line) {
                let (key, value) = split(w, b'=');
                if let Some(name) = option(key).filter(|_| !value.is_empty()) {
                    keep(&mut all, name, value, &path);
                }
            }
            ControlFlow::Continue(())
        });
    }
    let su = at.root.join("etc/pam.d/su");
    let _ = at.reader.lines(&su, |l| {
        let mut words = words(l);
        let needs = words.next() == Some(b"auth") && {
            let how = words.next();
            how == Some(b"required") || how == Some(b"requisite")
        };
        if needs && words.next().is_some_and(|m| m.ends_with(b"pam_wheel.so")) {
            keep(&mut all, "su.limited", b"pam_wheel", &su);
        }
        ControlFlow::Continue(())
    });
    if at.root.join("etc/pam.d").is_dir() {
        keep(&mut all, "pam.there", b"yes", &at.root.join("etc/pam.d"));
    }
    all.sort_by_key(|f| f.name);
    for f in &all {
        let file = at.called(&f.file);
        at.tell(Setting {
            name: f.name,
            value: &f.value,
            file: &file,
            only: b"",
        });
    }
}
