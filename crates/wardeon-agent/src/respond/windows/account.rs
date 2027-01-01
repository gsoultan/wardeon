// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Locks an account of this host and opens it again.

use std::io;

use wardeon_windows::account::{self, Account, DISABLED, Sid};
use wardeon_windows::session;

use crate::say;

/// How an account was before it was locked.
const ON: &str = "on";
const OFF: &str = "off";

/// The numbers of the accounts that Windows makes: who administers it, and
/// who stands for a domain's keys.
const ADMINISTRATOR: u32 = 500;
const KRBTGT: u32 = 502;

fn unseen(e: io::Error) -> String {
    format!("cannot read the accounts of this host: {e}")
}

/// What is known of the accounts of a host.
struct Known {
    /// What its accounts' numbers begin with.
    base: Sid,
    /// What it is called, or its domain if it keeps the accounts of one.
    host: String,
    accounts: Vec<Account>,
    /// Who is in the group of those who administer it.
    administrators: Vec<Sid>,
}

impl Known {
    fn read() -> io::Result<Known> {
        let base = account::computer()?;
        let mut accounts = Vec::new();
        account::accounts(|a| {
            accounts.push(a);
            true
        })?;
        let mut administrators = Vec::new();
        // Not in every language called the same.
        if let Some((_, group)) = Sid::ADMINISTRATORS.name() {
            account::members(&group, |m| {
                administrators.push(m);
                true
            })?;
        }
        let first = accounts.first().and_then(|a| base.with(a.number));
        let host = first.and_then(|s| s.name()).map(|(host, _)| host);
        Ok(Known {
            base,
            host: host.unwrap_or_default(),
            accounts,
            administrators,
        })
    }

    fn sid(&self, a: &Account) -> Option<Sid> {
        self.base.with(a.number)
    }

    /// The one that `name` means, as `name` or `HOST\name`.
    fn find(&self, name: &str) -> Option<&Account> {
        let name = match name.split_once('\\') {
            Some((of, name)) if of == "." || same(of, &self.host) => name,
            Some(_) => return None,
            None => name,
        };
        self.accounts.iter().find(|a| same(&a.name, name))
    }

    fn may_lock(&self, name: &str) -> Result<(String, String), String> {
        let found = self.find(name);
        let it = found.ok_or_else(|| format!("this host has no account {name:?} of its own"))?;
        let name = &it.name;
        if it.number == ADMINISTRATOR {
            return Err(format!(
                "{name} is the administrator Windows made, without whom nobody could undo it"
            ));
        }
        if it.number == KRBTGT {
            return Err(format!("without {name} nobody signs in to the domain"));
        }
        let off = it.flags & DISABLED != 0;
        let is_administrator = |a: &Account| {
            let sid = self.sid(a);
            sid.is_some_and(|s| self.administrators.contains(&s))
        };
        if !off && is_administrator(it) {
            let own = |sid: &Sid| sid.is_below(&self.base);
            let other = self
                .accounts
                .iter()
                .any(|a| a != it && a.flags & DISABLED == 0 && is_administrator(a));
            // Somebody of a domain, or a group of it.
            if !other && self.administrators.iter().all(own) {
                return Err(format!(
                    "{name} is the last one who can administer this host, and could not undo it"
                ));
            }
        }
        Ok((name.clone(), if off { OFF } else { ON }.into()))
    }
}

fn same(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase()
}

/// Whether the account `name` may be locked, what it is called, and how it is.
///
/// # Errors
/// If not, in words.
pub fn may_lock(name: &str) -> Result<(String, String), String> {
    Known::read().map_err(unseen)?.may_lock(name)
}

/// Locks it, and ends what runs for it.
///
/// # Errors
/// If it cannot be locked, in words.
pub fn lock(name: &str) -> Result<(), String> {
    let known = Known::read().map_err(unseen)?;
    let it = known.find(name).ok_or("it is gone")?;
    account::set_flags(&it.name, it.flags | DISABLED)
        .map_err(|e| format!("Windows does not lock it: {e}"))?;
    if let Some(sid) = known.sid(it) {
        match session::sign_out(&sid) {
            Ok(0) => {}
            Ok(n) => say!("ended {n} programs of {name}"),
            Err(e) => say!("{name} is locked, and not all it runs could be ended: {e}"),
        }
    }
    Ok(())
}

/// Has it be as it `was`, unless it was changed since.
///
/// # Errors
/// If that fails, in words.
pub fn open(name: &str, was: &str) -> Result<(), String> {
    if was == OFF {
        return Ok(());
    }
    let known = Known::read().map_err(unseen)?;
    // It may be gone.
    match known.find(name) {
        Some(it) if it.flags & DISABLED != 0 => account::set_flags(&it.name, it.flags & !DISABLED)
            .map_err(|e| format!("cannot open the account {name} again: {e}")),
        _ => Ok(()),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn account(name: &str, number: u32, flags: u32) -> Account {
        Account {
            name: name.into(),
            number,
            flags,
            ..Account::default()
        }
    }

    fn known() -> Known {
        let base: Sid = "S-1-5-21-1-2-3".parse().unwrap();
        Known {
            base,
            host: "WEB-01".into(),
            accounts: vec![
                account("Administrator", 500, DISABLED | 1),
                account("krbtgt", 502, DISABLED | 1),
                account("Ann Lee", 1001, 1),
                account("bob", 1002, 1),
                account("eve", 1003, DISABLED | 1),
            ],
            administrators: vec![base.with(500).unwrap(), base.with(1002).unwrap()],
        }
    }

    #[test]
    fn an_account_is_found_by_any_name_windows_has_for_it() {
        let known = known();
        let ann = Ok(("Ann Lee".to_owned(), ON.to_owned()));
        for name in [
            "Ann Lee",
            "ann lee",
            r"WEB-01\Ann Lee",
            r"web-01\ANN LEE",
            r".\ann lee",
        ] {
            assert_eq!(known.may_lock(name), ann, "{name}");
        }
        let eve = Ok(("eve".to_owned(), OFF.to_owned()));
        assert_eq!(known.may_lock("eve"), eve);
        for name in [
            "ann",
            r"CORP\ann lee",
            r"\ann lee",
            "SYSTEM",
            "ann lee@corp",
        ] {
            let why = known.may_lock(name).unwrap_err();
            assert!(why.contains("no account"), "{name}: {why}");
        }
    }

    #[test]
    fn who_looks_after_the_host_can_still_sign_in() {
        let mut known = known();
        let why = |k: &Known, name: &str| k.may_lock(name).unwrap_err();
        assert!(why(&known, "administrator").contains("Windows made"));
        assert!(why(&known, "krbtgt").contains("domain"));
        // The other one cannot sign in.
        assert!(why(&known, "bob").contains("last one"));
        let ann = known.base.with(1001).unwrap();
        known.administrators.push(ann);
        assert!(known.may_lock("bob").is_ok() && known.may_lock("Ann Lee").is_ok());
        known.administrators.pop();
        // One of a domain can.
        let other: Sid = "S-1-5-21-9-9-9-512".parse().unwrap();
        known.administrators.push(other);
        assert!(known.may_lock("bob").is_ok());
    }

    #[test]
    fn this_host_has_an_administrator_nobody_locks() {
        if wardeon_windows::eventlog::is_wine() {
            return;
        }
        let known = Known::read().unwrap();
        let first = known.accounts.iter().find(|a| a.number == 500).unwrap();
        assert!(!known.host.is_empty());
        let name = format!(r"{}\{}", known.host, first.name);
        assert!(may_lock(&name).unwrap_err().contains("Windows made"));
    }
}
