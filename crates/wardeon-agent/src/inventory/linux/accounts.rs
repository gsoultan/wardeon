// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The accounts of this host: who they are, what groups they are in, and how
//! they can sign in. Of a password only whether there is one is told.

use std::io;
use std::ops::ControlFlow;
use std::path::Path;

use super::ACCOUNTS;
use super::body::Body;
use super::read::{Reader, number, split};

const MAX_ACCOUNTS: usize = 5_000;
const MAX_GROUPS: usize = 5_000;
/// Of one account.
const MAX_MEMBER_OF: usize = 100;

/// Groups whose members can become root, if only by way of what they may do:
/// a container can be given the whole disk.
const ADMINISTRATORS: &[&[u8]] = &[
    b"admin",
    b"disk",
    b"docker",
    b"incus-admin",
    b"lxd",
    b"sudo",
    b"wheel",
];

/// What a shell is called that lets nobody in.
pub(super) const NO_SHELLS: &[&[u8]] = &[b"false", b"halt", b"nologin", b"shutdown", b"sync"];

// As in `PasswordState`.
const UNKNOWN: u64 = 0;
pub(super) const NONE: u64 = 1;
const LOCKED: u64 = 2;
pub(super) const SET: u64 = 3;

struct Group {
    id: u64,
    name: Vec<u8>,
    members: Vec<u8>,
}

/// The fields of a line of `/etc/passwd` and its like.
pub(super) fn fields<const N: usize>(line: &[u8]) -> Option<[&[u8]; N]> {
    let mut all = [&b""[..]; N];
    let mut parts = line.split(|b| *b == b':');
    for field in &mut all {
        *field = parts.next()?;
    }
    (!line.starts_with(b"#")).then_some(all)
}

fn groups(root: &Path, reader: &mut Reader) -> io::Result<Vec<Group>> {
    let mut all = Vec::new();
    reader.lines(&root.join("etc/group"), |l| {
        if let Some([name, _, id, members]) = fields(l)
            && let Some(id) = number(id)
        {
            all.push(Group {
                id,
                name: name.to_vec(),
                members: members.to_vec(),
            });
        }
        more(all.len() < MAX_GROUPS)
    })?;
    Ok(all)
}

fn more(yes: bool) -> ControlFlow<()> {
    if yes {
        ControlFlow::Continue(())
    } else {
        ControlFlow::Break(())
    }
}

/// What the field for the password says.
pub(super) fn password(field: &[u8]) -> u64 {
    match field {
        b"" => NONE,
        [b'!' | b'*', ..] => LOCKED,
        // It is in `/etc/shadow`, which could not be read.
        b"x" => UNKNOWN,
        _ => SET,
    }
}

/// The names of all accounts by their numbers, for what else they own.
#[derive(Debug, Default)]
pub struct Names(Vec<(u64, Vec<u8>)>);

impl Names {
    /// Reads them again.
    pub fn read(&mut self, root: &Path, reader: &mut Reader) {
        self.0.clear();
        let all = &mut self.0;
        let _ = reader.lines(&root.join("etc/passwd"), |l| {
            if let Some([name, _, id]) = fields(l)
                && let Some(id) = number(id)
            {
                all.push((id, name.to_vec()));
            }
            more(all.len() < MAX_ACCOUNTS)
        });
        // The first of two with one number is what the system says, too.
        all.sort_by_key(|(id, _)| *id);
    }

    /// The name of the account `id`, or its number if it has none here, as
    /// those inside a container do.
    pub fn of(&self, id: u64) -> std::borrow::Cow<'_, [u8]> {
        let at = self.0.partition_point(|(n, _)| *n < id);
        match self.0.get(at).filter(|(n, _)| *n == id) {
            Some((_, name)) => name.into(),
            None => id.to_string().into_bytes().into(),
        }
    }
}

/// Writes them.
///
/// # Errors
/// If they cannot be read. Nobody is gone because of that.
pub fn write(root: &Path, reader: &mut Reader, to: &mut Body) -> io::Result<()> {
    let groups = groups(root, reader)?;
    let mut passwords: Vec<(Vec<u8>, u64)> = Vec::new();
    let _ = reader.lines(&root.join("etc/shadow"), |l| {
        if let Some([name, field]) = fields(l) {
            passwords.push((name.to_vec(), password(field)));
        }
        more(passwords.len() < MAX_ACCOUNTS)
    });
    reader.lines(&root.join("etc/passwd"), |l| {
        let Some([name, given, id, group, about, home, shell]) = fields(l) else {
            return ControlFlow::Continue(());
        };
        let own = number(group);
        let member = |g: &&Group| {
            own == Some(g.id)
                || g.members
                    .split(|b| *b == b',')
                    .any(|m| m.trim_ascii() == name)
        };
        let has = passwords.iter().find(|(n, _)| n == name);
        let can_sign_in = !NO_SHELLS.contains(&shell.rsplit(|b| *b == b'/').next().unwrap_or(b""));
        to.item(ACCOUNTS, MAX_ACCOUNTS, |a| {
            a.text(1, name);
            a.text(2, id);
            // The name comes first of what may be there, with commas.
            a.text(3, split(about, b',').0);
            a.text(4, home);
            a.text(5, shell);
            let mut administrator = number(id) == Some(0);
            for g in groups.iter().filter(member).take(MAX_MEMBER_OF) {
                a.text(6, &g.name);
                administrator |= ADMINISTRATORS.contains(&g.name.as_slice());
            }
            a.number(
                7,
                if given == b"x" {
                    has.map_or(UNKNOWN, |(_, p)| *p)
                } else {
                    password(given)
                },
            );
            a.number(8, administrator.into());
            a.number(9, can_sign_in.into());
        });
        ControlFlow::Continue(())
    })
}
