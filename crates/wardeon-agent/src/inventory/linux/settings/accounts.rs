// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What is wrong with an account, such as one without a password, and the
//! defaults for new ones. Of a password only how it is kept is told.

use std::collections::HashMap;
use std::io;
use std::ops::ControlFlow;

use super::super::accounts::{NONE, SET, fields, password};
use super::super::read::{number, words};
use super::{At, Setting};

/// The defaults that matter here, from `login.defs`.
pub(super) const DEFAULTS: &[&str] = &["ENCRYPT_METHOD", "HOME_MODE", "UMASK"];

/// How a password is kept, by the start of what is kept.
fn kept(field: &[u8]) -> &'static [u8] {
    const WAYS: &[(&[u8], &[u8])] = &[
        (b"$y$", b"yescrypt"),
        (b"$gy$", b"gost-yescrypt"),
        (b"$7$", b"scrypt"),
        (b"$2", b"bcrypt"),
        (b"$6$", b"sha512"),
        (b"$5$", b"sha256"),
        (b"$sha1", b"sha1"),
        (b"$3$", b"nt"),
        (b"$md5", b"sunmd5"),
        (b"$1$", b"md5"),
    ];
    let way = WAYS.iter().find(|(start, _)| field.starts_with(start));
    match way {
        Some((_, name)) => name,
        None if field.starts_with(b"$") => b"unknown",
        None => b"des",
    }
}

pub fn write(at: &mut At<'_>) -> io::Result<()> {
    let passwd = at.root.join("etc/passwd");
    let shadow = at.root.join("etc/shadow");
    let (of_passwd, of_shadow) = (at.called(&passwd), at.called(&shadow));
    // Each that is wrong, in the order of the file.
    let mut wrong: Vec<(&'static str, &'static [u8], bool, Vec<u8>)> = Vec::new();
    let mut ids: HashMap<u64, Vec<u8>> = HashMap::new();
    at.reader.lines(&passwd, |l| {
        let Some([name, given, id]) = fields(l) else {
            return ControlFlow::Continue(());
        };
        let Some(id) = number(id) else {
            return ControlFlow::Continue(());
        };
        if id == 0 && name != b"root" {
            wrong.push(("account.root-too", b"yes", false, name.to_vec()));
        } else if ids.contains_key(&id) {
            wrong.push(("account.same-id", b"yes", false, name.to_vec()));
        }
        ids.entry(id).or_insert_with(|| name.to_vec());
        match password(given) {
            NONE => wrong.push(("account.no-password", b"yes", false, name.to_vec())),
            SET => wrong.push(("account.password-for-all", b"yes", false, name.to_vec())),
            _ => {}
        }
        ControlFlow::Continue(())
    })?;
    let read = at.reader.lines(&shadow, |l| {
        if let Some([name, field]) = fields(l) {
            match password(field) {
                NONE => wrong.push(("account.no-password", b"yes", true, name.to_vec())),
                SET => wrong.push(("account.password-kept", kept(field), true, name.to_vec())),
                _ => {}
            }
        }
        ControlFlow::Continue(())
    });
    for (name, value, in_shadow, who) in &wrong {
        at.tell(Setting {
            name,
            value,
            file: if *in_shadow { &of_shadow } else { &of_passwd },
            only: who,
        });
    }
    if read.is_err() {
        at.unread("account.no-password", &of_shadow);
        at.unread("account.password-kept", &of_shadow);
    }
    defaults(at);
    Ok(())
}

fn defaults(at: &mut At<'_>) {
    let path = at.root.join("etc/login.defs");
    let mut all: Vec<(&str, Vec<u8>)> = Vec::new();
    let _ = at.reader.lines(&path, |l| {
        let mut words = words(l);
        if let (Some(key), Some(value)) = (words.next(), words.next())
            && let Some(name) = DEFAULTS.iter().find(|d| d.as_bytes() == key)
        {
            all.push((name, value.to_vec()));
        }
        ControlFlow::Continue(())
    });
    let file = at.called(&path);
    for name in DEFAULTS {
        // The last one holds.
        if let Some((_, value)) = all.iter().rfind(|(n, _)| n == name) {
            at.tell(Setting {
                name: &format!("login.{name}"),
                value,
                file: &file,
                only: b"",
            });
        }
    }
}
