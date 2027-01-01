// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What changed on a host from one inventory to the next, as events of that
//! host: what was installed, who listens now, and who can sign in.

use std::cmp::Ordering;
use std::collections::HashMap;
use std::fmt::Write as _;

use wardeon_core::wire::Batch;
use wardeon_core::{Event, Limits, ecs, source};

use super::item::Item;
use crate::proto::wardeon::v1::{Inventory, LocalAccount, Package, PasswordState, Port};

/// The most events of one part. An upgrade of a whole system changes fewer
/// packages.
const MAX_TOLD: usize = 2_000;

/// What makes the events, all of them about one host.
struct Tell {
    batch: Batch,
    event: Event,
    now: i64,
    told: usize,
    more: usize,
}

impl Tell {
    /// Records that `action` was done, with what is not empty of `fields`.
    fn tell(&mut self, category: &str, action: &str, text: &str, fields: &[(&str, &str)]) {
        if self.told >= MAX_TOLD {
            self.more += 1;
            return;
        }
        self.told += 1;
        self.event.reset(self.now, source::INVENTORY);
        self.event.set_message(text);
        self.event.push_field(ecs::EVENT_CATEGORY, category);
        self.event.push_field(ecs::EVENT_ACTION, action);
        for (name, value) in fields.iter().filter(|(_, v)| !v.is_empty()) {
            self.event.push_field(name, value);
        }
        self.batch.push(&self.event);
    }

    fn end(mut self) -> Batch {
        if self.more > 0 {
            let more = self.more;
            (self.told, self.more) = (0, 0);
            let text = format!("{more} more changes of this host's inventory are not told of");
            let count = more.to_string();
            self.tell(
                "host",
                "changes-left-out",
                &text,
                &[("event.count", &count)],
            );
        }
        self.batch
    }
}

/// The events of `host` about what is not in `old` as it is in `new`. None if
/// nothing was known before.
pub fn events(host: &str, old: Option<Inventory>, new: &Inventory, now: i64) -> Batch {
    let mut tell = Tell {
        batch: Batch::new(),
        event: Event::new(now, source::INVENTORY, Limits::DEFAULT),
        now,
        told: 0,
        more: 0,
    };
    tell.batch.clear(host);
    if let Some(mut old) = old {
        // One that did not fit then may have been there all the time, and one
        // that does not now may be there still.
        let sure = (old.left_out == 0, new.left_out == 0);
        packages(&mut tell, &between(&mut old.packages, &new.packages, sure));
        ports(&mut tell, &between(&mut old.ports, &new.ports, sure));
        accounts(&mut tell, between(&mut old.accounts, &new.accounts, sure));
    }
    tell.end()
}

/// How a list changed.
struct Between<'a, T> {
    came: Vec<&'a T>,
    gone: Vec<&'a T>,
    /// What is there as before, perhaps with something else in it.
    both: Vec<(&'a T, &'a T)>,
}

/// Compares two lists, of which `new` is in order. `sure` says whether what is
/// not in the old one came, and what is not in the new one is gone.
fn between<'a, T: Item + PartialEq>(
    old: &'a mut [T],
    new: &'a [T],
    sure: (bool, bool),
) -> Between<'a, T> {
    // In order already, but for one that another version of the hub kept.
    old.sort_by(T::order);
    let old: &'a [T] = old;
    let (mut old, mut new) = (old.iter().peekable(), new.iter().peekable());
    let mut all = Between {
        came: Vec::new(),
        gone: Vec::new(),
        both: Vec::new(),
    };
    loop {
        let next = match (old.peek(), new.peek()) {
            (Some(o), Some(n)) => o.order(n),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => break,
        };
        match next {
            Ordering::Less => all.gone.extend(old.next().filter(|_| sure.1)),
            Ordering::Greater => all.came.extend(new.next().filter(|_| sure.0)),
            Ordering::Equal => {
                let pair = old.next().zip(new.next());
                all.both.extend(pair.filter(|(o, n)| o != n));
            }
        }
    }
    all
}

/// What tells a package from others that may be there at the same time.
fn key(p: &Package) -> (&str, &str, &str) {
    (&p.name, &p.architecture, &p.user)
}

fn first<'a>(all: &[&'a Package]) -> Option<(&'a str, &'a str, &'a str)> {
    all.first().map(|p| key(p))
}

fn packages(tell: &mut Tell, all: &Between<'_, Package>) {
    let of = |p: &Package| -> [(&'static str, String); 5] {
        [
            ("package.name", p.name.clone()),
            ("package.version", p.version.clone()),
            ("package.architecture", p.architecture.clone()),
            ("package.type", p.format.clone()),
            (ecs::USER_NAME, p.user.clone()),
        ]
    };
    let whose = |p: &Package| match p.user.as_str() {
        "" => String::new(),
        user => format!(" for {user}"),
    };
    // Both are in order, so those of one name are beside each other.
    let same = |a: &Package, b: &Package| key(a) == key(b);
    let mut gone = all.gone.chunk_by(|a, b| same(a, b)).peekable();
    let mut came = all.came.chunk_by(|a, b| same(a, b)).peekable();
    loop {
        let (g, c) = (gone.peek().copied(), came.peek().copied());
        let (gk, ck) = (g.and_then(first), c.and_then(first));
        if gk.is_none() && ck.is_none() {
            break;
        }
        // One version in place of another is an update.
        if gk == ck
            && let (Some([old]), Some([new])) = (g, c)
        {
            let text = format!(
                "{} was updated from {} to {}{}",
                new.name,
                old.version,
                new.version,
                whose(new)
            );
            let [name, version, architecture, kind, user] = of(new);
            let before = ("package.previous_version", old.version.clone());
            let fields = [name, version, before, architecture, kind, user];
            let fields = fields.each_ref().map(|(n, v)| (*n, v.as_str()));
            tell.tell("package", "package-updated", &text, &fields);
            gone.next();
            came.next();
            continue;
        }
        let first_gone = gk.is_some() && (ck.is_none() || gk <= ck);
        let (group, action, was) = if first_gone {
            (gone.next(), "package-removed", "removed")
        } else {
            (came.next(), "package-installed", "installed")
        };
        for p in group.into_iter().flatten() {
            let text = format!("{} {} was {was}{}", p.name, p.version, whose(p));
            let fields = of(p);
            let fields = fields.each_ref().map(|(n, v)| (*n, v.as_str()));
            tell.tell("package", action, &text, &fields);
        }
    }
}

fn ports(tell: &mut Tell, all: &Between<'_, Port>) {
    let closed = all.gone.iter().map(|p| (p, false));
    for (p, open) in closed.chain(all.came.iter().map(|p| (p, true))) {
        let number = p.port.to_string();
        let at = match p.address.as_str() {
            "0.0.0.0" => "every address",
            "::" => "every address, over IPv6 too",
            a => a,
        };
        let (who, what) = (&p.user, p.transport.to_uppercase());
        let by = if p.process.is_empty() {
            String::new()
        } else {
            format!(", with {}", p.process)
        };
        let (action, text) = if open {
            (
                "port-opened",
                format!("{who} listens on {what} port {number} of {at}{by}"),
            )
        } else {
            (
                "port-closed",
                format!("{who} no longer listens on {what} port {number} of {at}{by}"),
            )
        };
        let fields = [
            (ecs::NETWORK_TRANSPORT, p.transport.as_str()),
            ("server.ip", &p.address),
            ("server.port", &number),
            (ecs::USER_NAME, &p.user),
            (ecs::PROCESS_NAME, &p.process),
        ];
        tell.tell("network", action, &text, &fields);
    }
}

fn word(p: PasswordState) -> &'static str {
    match p {
        PasswordState::Unspecified => "",
        PasswordState::None => "none",
        PasswordState::Locked => "locked",
        PasswordState::Set => "set",
    }
}

/// Those of `all` that are not in `others`.
fn without(all: &[String], others: &[String]) -> String {
    let all: Vec<&str> = all
        .iter()
        .filter(|g| !others.contains(g))
        .map(String::as_str)
        .collect();
    all.join(",")
}

/// Whether `a` is of Windows, where an account has no shell, and a number that
/// no other one ever had.
fn is_windows(a: &LocalAccount) -> bool {
    a.id.starts_with("S-")
}

/// Takes those that only have another name now from what came and is gone.
fn renamed<'a>(all: &mut Between<'a, LocalAccount>) -> Vec<(&'a LocalAccount, &'a LocalAccount)> {
    let named = |all: &[&'a LocalAccount]| -> HashMap<&'a str, &'a LocalAccount> {
        let windows = all.iter().filter(|a| is_windows(a));
        windows.map(|a| (a.id.as_str(), *a)).collect()
    };
    let (gone, came) = (named(&all.gone), named(&all.came));
    all.gone.retain(|a| !came.contains_key(a.id.as_str()));
    all.came.retain(|a| !gone.contains_key(a.id.as_str()));
    let pair = |(id, old): (&&str, &&'a LocalAccount)| Some((*old, *came.get(id)?));
    gone.iter().filter_map(pair).collect()
}

fn accounts(tell: &mut Tell, mut all: Between<'_, LocalAccount>) {
    let renamed = renamed(&mut all);
    all.both.extend(renamed);
    let yes = |y: bool| if y { "yes" } else { "no" };
    let mut say = |action: &str, text: &str, a: &LocalAccount, more: &[(&str, &str)]| {
        let groups = a.groups.join(",");
        let mut fields = vec![
            (ecs::USER_NAME, a.name.as_str()),
            (ecs::USER_ID, &a.id),
            ("user.groups", &groups),
            ("user.shell", &a.shell),
            ("user.home", &a.home),
            ("user.password", word(a.password)),
            ("user.administrator", yes(a.administrator)),
            ("user.can_sign_in", yes(a.can_sign_in)),
        ];
        fields.extend_from_slice(more);
        tell.tell("iam", action, text, &fields);
    };
    for a in &all.gone {
        say(
            "account-removed",
            &format!("the account {} was removed", a.name),
            a,
            &[],
        );
    }
    for a in &all.came {
        let mut text = format!("the account {} was added, with ID {}", a.name, a.id);
        if !a.groups.is_empty() {
            let _ = write!(text, ", in {}", a.groups.join(", "));
        }
        if !is_windows(a) {
            let _ = write!(text, ", and the shell {}", shell(a));
        }
        say("account-added", &text, a, &[]);
    }
    for (old, new) in &all.both {
        let (added, removed) = (
            without(&new.groups, &old.groups),
            without(&old.groups, &new.groups),
        );
        let (mut changed, mut text) = (Vec::new(), String::new());
        let mut change = |what: &'static str, how: std::fmt::Arguments<'_>| {
            changed.push(what);
            let _ = write!(text, "{}{how}", if text.is_empty() { " " } else { "; " });
        };
        // One that nobody could name is called by its number.
        let named = |a: &LocalAccount| a.name != a.id;
        if old.name != new.name && named(old) && named(new) {
            change("name", format_args!("was called {}", old.name));
        }
        if old.id != new.id {
            change("id", format_args!("has ID {} and had {}", new.id, old.id));
        }
        if !added.is_empty() {
            change("groups", format_args!("is now in {added}"));
        }
        if !removed.is_empty() {
            change("groups", format_args!("is no longer in {removed}"));
        }
        if old.shell != new.shell {
            change(
                "shell",
                format_args!("has the shell {} and had {}", shell(new), shell(old)),
            );
        }
        if old.home != new.home && old.home.is_empty() {
            change("home", format_args!("has its home in {} now", new.home));
        } else if old.home != new.home {
            change(
                "home",
                format_args!("has its home in {} and had it in {}", new.home, old.home),
            );
        }
        // Whether there is one is not known where it may not be looked up.
        let known = |a: &LocalAccount| a.password != PasswordState::Unspecified;
        if old.password != new.password && known(old) && known(new) {
            change(
                "password",
                format_args!(
                    "has {}",
                    match new.password {
                        PasswordState::None => "no password any more",
                        PasswordState::Locked => "its password locked",
                        _ => "a password now",
                    }
                ),
            );
        }
        if old.full_name != new.full_name {
            change(
                "full_name",
                format_args!("is called {:?} and was {:?}", new.full_name, old.full_name),
            );
        }
        if old.can_sign_in != new.can_sign_in && is_windows(new) {
            let now = if new.can_sign_in {
                "can sign in now"
            } else {
                "can no longer sign in"
            };
            change("can_sign_in", format_args!("{now}"));
        }
        // The rest follows from the others, unless this version counts
        // otherwise.
        if changed.is_empty() {
            continue;
        }
        if old.administrator != new.administrator {
            changed.push("administrator");
        }
        changed.dedup();
        let changed = changed.join(",");
        let more = [
            ("user.changed", changed.as_str()),
            ("user.added_to", &added),
            ("user.removed_from", &removed),
        ];
        say(
            "account-changed",
            &format!("the account {}{text}", new.name),
            new,
            &more,
        );
    }
}

/// The shell of an account that names none is this one.
fn shell(a: &LocalAccount) -> &str {
    if a.shell.is_empty() {
        "/bin/sh"
    } else {
        &a.shell
    }
}
