// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The accounts of this host, and who else administers it: on a computer in a
//! domain that is often nobody from here.
//!
//! On a domain controller the accounts are those of the whole domain and not
//! of the host, so only its administrators are told.

use std::hash::{DefaultHasher, Hash as _, Hasher as _};
use std::io;

use wardeon_windows::account::{self, Account, DISABLED, MAY_HAVE_NO_PASSWORD, Sid};
use wardeon_windows::registry::{self, Room};

use super::ACCOUNTS;
use super::body::Body;
use super::names::Names;

const MAX_ACCOUNTS: usize = 5_000;
const MAX_GROUPS: usize = 1_000;
const MAX_MEMBERS: usize = 5_000;
/// Of one account.
const MAX_MEMBER_OF: usize = 100;

/// Where it says what this host is in its domain.
const ROLE: &str = r"HKLM\SYSTEM\CurrentControlSet\Control\ProductOptions";
const CONTROLLER: &str = "LanmanNT";

/// Where the folder of each of them is.
pub const PEOPLE: &str = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";

// As in `PasswordState`. Whether one that may have no password has one, nobody
// says.
const UNKNOWN: u64 = 0;
const SET: u64 = 3;

/// What is cheap to ask for, and changes with nearly anything else.
pub struct Look {
    computer: Sid,
    accounts: Vec<Account>,
    /// The name of the group of those who administer this host, which is
    /// another one in each language.
    group: String,
    administrators: Vec<Sid>,
}

impl Look {
    /// Stands for it.
    pub fn stamp(&self) -> u64 {
        let mut hasher = DefaultHasher::new();
        for a in &self.accounts {
            (a.number, a.flags, &a.name, &a.full_name).hash(&mut hasher);
        }
        self.administrators.hash(&mut hasher);
        hasher.finish()
    }
}

/// Looks.
///
/// # Errors
/// If Windows does not say who there is. Nobody is gone because of that.
pub fn look() -> io::Result<Look> {
    let mut accounts = Vec::new();
    if registry::text(ROLE, "ProductType")? != CONTROLLER {
        account::accounts(|a| {
            accounts.push(a);
            accounts.len() < MAX_ACCOUNTS
        })?;
    }
    let (_, group) = Sid::ADMINISTRATORS
        .name()
        .ok_or_else(|| io::Error::other("nobody knows what the group Administrators is called"))?;
    Ok(Look {
        computer: account::computer()?,
        accounts,
        administrators: members(&group)?,
        group,
    })
}

fn members(group: &str) -> io::Result<Vec<Sid>> {
    let mut all = Vec::new();
    account::members(group, |m| {
        all.push(m);
        all.len() < MAX_MEMBERS
    })?;
    Ok(all)
}

/// Writes what was seen by `look`, and what else there is to know of them.
///
/// # Errors
/// If that cannot be read.
pub fn write(look: Look, names: &mut Names, room: &mut Room, to: &mut Body) -> io::Result<()> {
    let Look {
        computer,
        accounts,
        group,
        administrators,
    } = look;
    let mut groups = vec![(group.clone(), administrators.clone())];
    let mut others = Vec::new();
    if !accounts.is_empty() {
        account::groups(|g| {
            if g != group {
                others.push(g);
            }
            others.len() < MAX_GROUPS
        })?;
    }
    // One that is gone by now has nobody in it.
    groups.extend(others.into_iter().filter_map(|g| {
        let in_it = members(&g).ok()?;
        (!in_it.is_empty()).then_some((g, in_it))
    }));
    let own: Vec<(Option<Sid>, Account)> = accounts
        .into_iter()
        .map(|a| (computer.with(a.number), a))
        .collect();
    for (sid, a) in &own {
        let Some(sid) = sid else { continue };
        let id = sid.to_string();
        let home = room
            .open(&format!(r"{PEOPLE}\{id}"))
            .ok()
            .and_then(|k| k.text(room, "ProfileImagePath"));
        to.item(ACCOUNTS, MAX_ACCOUNTS, |to| {
            to.text(1, a.name.as_bytes());
            to.text(2, id.as_bytes());
            to.text(3, a.full_name.as_bytes());
            to.text(4, home.unwrap_or_default().as_bytes());
            let of = groups.iter().filter(|(_, all)| all.contains(sid));
            for (g, _) in of.take(MAX_MEMBER_OF) {
                to.text(6, g.as_bytes());
            }
            let sure = a.flags & MAY_HAVE_NO_PASSWORD == 0;
            to.number(7, if sure { SET } else { UNKNOWN });
            to.number(8, administrators.contains(sid).into());
            to.number(9, (a.flags & DISABLED == 0).into());
        });
    }
    let here = |s: &&Sid| own.iter().any(|(o, _)| o.as_ref() == Some(s));
    for sid in administrators.iter().filter(|s| !here(s)) {
        let name = names.of(sid);
        to.item(ACCOUNTS, MAX_ACCOUNTS, |to| {
            to.text(1, name.as_bytes());
            to.text(2, sid.to_string().as_bytes());
            to.text(6, group.as_bytes());
            to.number(8, 1);
            to.number(9, 1);
        });
    }
    Ok(())
}
