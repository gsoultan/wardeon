// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What is in an inventory: how much of it the hub takes, in which order it
//! is kept, and what is found in it.
//!
//! It comes from a host an attacker may control. What is in a list is counted
//! before anything is made of it, so a message of a megabyte cannot become a
//! hundred in memory.

use std::cmp::Ordering;

use kinetio_http::protobuf::{DecodeError, Message, Reader, WireType};

use crate::alerts::cut;
use crate::proto::wardeon::v1::{
    Container, ContainerState, Inventory, InventoryItem, InventoryPart, LocalAccount, Network,
    Package, Port, Process, Setting, System,
};

/// The most bytes of what is no list: a system and a network.
const MAX_ONE_BYTES: usize = 64 * 1024;
/// The most bytes of a name, a version and the like.
const MAX_TEXT: usize = 256;
/// The most bytes of a program with its arguments, and of a list in a text.
const MAX_COMMAND: usize = 1024;
/// The most groups of an account, and disks and addresses of a host.
const MAX_INNER: usize = 1000;

const TOLD: u32 = 1;
const LEFT_OUT: u32 = 2;
const SYSTEM: u32 = 3;
const NETWORK: u32 = 4;

/// One of a list.
pub trait Item: Message {
    /// Its field in `Inventory`.
    const TAG: u32;
    /// The most of them on one host.
    const MOST: usize;
    /// What the list is called.
    const WHAT: &'static str;

    /// Cuts what is too long for anything it could be.
    fn clean(&mut self);
    /// Which comes first. Two that are the same in this are the same.
    fn order(&self, other: &Self) -> Ordering;
    /// Whether `word` is in it, whatever its capitals. A number is found
    /// only whole.
    fn has(&self, word: &str) -> bool;
    /// As the one thing in an item of `host`.
    fn on(self, host: &str) -> InventoryItem;
}

impl Item for Package {
    const TAG: u32 = 5;
    const MOST: usize = 10_000;
    const WHAT: &'static str = "packages";

    fn clean(&mut self) {
        for text in [
            &mut self.name,
            &mut self.version,
            &mut self.architecture,
            &mut self.vendor,
            &mut self.source,
            &mut self.format,
            &mut self.user,
            &mut self.source_version,
            &mut self.module,
        ] {
            tidy(text, MAX_TEXT);
        }
    }

    fn order(&self, other: &Self) -> Ordering {
        (&self.name, &self.architecture, &self.user, &self.version).cmp(&(
            &other.name,
            &other.architecture,
            &other.user,
            &other.version,
        ))
    }

    fn has(&self, word: &str) -> bool {
        let all = [
            &self.name,
            &self.version,
            &self.architecture,
            &self.vendor,
            &self.source,
            &self.format,
            &self.user,
        ];
        all.iter().any(|t| within(t, word))
    }

    fn on(self, host: &str) -> InventoryItem {
        InventoryItem {
            package: Some(self),
            ..of(host)
        }
    }
}

impl Item for Port {
    const TAG: u32 = 6;
    const MOST: usize = 2_000;
    const WHAT: &'static str = "ports";

    fn clean(&mut self) {
        for text in [
            &mut self.transport,
            &mut self.address,
            &mut self.user,
            &mut self.process,
        ] {
            tidy(text, MAX_TEXT);
        }
    }

    fn order(&self, other: &Self) -> Ordering {
        (self.port, &self.transport, &self.address, &self.user).cmp(&(
            other.port,
            &other.transport,
            &other.address,
            &other.user,
        ))
    }

    fn has(&self, word: &str) -> bool {
        let all = [&self.transport, &self.address, &self.user, &self.process];
        word.parse() == Ok(self.port) || all.iter().any(|t| within(t, word))
    }

    fn on(self, host: &str) -> InventoryItem {
        InventoryItem {
            port: Some(self),
            ..of(host)
        }
    }
}

impl Item for Process {
    const TAG: u32 = 7;
    const MOST: usize = 2_000;
    const WHAT: &'static str = "processes";

    fn clean(&mut self) {
        tidy(&mut self.name, MAX_TEXT);
        tidy(&mut self.user, MAX_TEXT);
        tidy(&mut self.command, MAX_COMMAND);
    }

    fn order(&self, other: &Self) -> Ordering {
        self.pid.cmp(&other.pid)
    }

    fn has(&self, word: &str) -> bool {
        let all = [&self.name, &self.user, &self.command];
        word.parse() == Ok(self.pid) || all.iter().any(|t| within(t, word))
    }

    fn on(self, host: &str) -> InventoryItem {
        InventoryItem {
            process: Some(self),
            ..of(host)
        }
    }
}

impl Item for LocalAccount {
    const TAG: u32 = 8;
    const MOST: usize = 5_000;
    const WHAT: &'static str = "accounts";

    fn clean(&mut self) {
        for text in [
            &mut self.name,
            &mut self.id,
            &mut self.full_name,
            &mut self.home,
            &mut self.shell,
        ] {
            tidy(text, MAX_TEXT);
        }
        self.groups.truncate(MAX_INNER);
        self.groups.iter_mut().for_each(|g| tidy(g, MAX_TEXT));
        self.groups.sort_unstable();
        self.groups.dedup();
    }

    fn order(&self, other: &Self) -> Ordering {
        self.name.cmp(&other.name)
    }

    fn has(&self, word: &str) -> bool {
        let all = [&self.name, &self.full_name, &self.home, &self.shell];
        self.id.eq_ignore_ascii_case(word)
            || all.into_iter().chain(&self.groups).any(|t| within(t, word))
    }

    fn on(self, host: &str) -> InventoryItem {
        InventoryItem {
            account: Some(self),
            ..of(host)
        }
    }
}

impl Item for Setting {
    const TAG: u32 = 9;
    const MOST: usize = 2_000;
    const WHAT: &'static str = "settings";

    fn clean(&mut self) {
        for text in [
            &mut self.name,
            &mut self.value,
            &mut self.file,
            &mut self.only,
        ] {
            tidy(text, 2 * MAX_TEXT);
        }
    }

    fn order(&self, other: &Self) -> Ordering {
        (&self.name, &self.file, &self.only, &self.value).cmp(&(
            &other.name,
            &other.file,
            &other.only,
            &other.value,
        ))
    }

    fn has(&self, word: &str) -> bool {
        let all = [&self.name, &self.value, &self.file, &self.only];
        all.iter().any(|t| within(t, word))
    }

    fn on(self, host: &str) -> InventoryItem {
        InventoryItem {
            setting: Some(self),
            ..of(host)
        }
    }
}

impl Item for Container {
    const TAG: u32 = 10;
    const MOST: usize = 1_000;
    const WHAT: &'static str = "containers";

    fn clean(&mut self) {
        for text in [
            &mut self.name,
            &mut self.id,
            &mut self.image,
            &mut self.user,
        ] {
            tidy(text, MAX_TEXT);
        }
        for text in [
            &mut self.command,
            &mut self.ports,
            &mut self.mounts,
            &mut self.shares,
            &mut self.capabilities,
            &mut self.devices,
            &mut self.security,
        ] {
            tidy(text, MAX_COMMAND);
        }
    }

    fn order(&self, other: &Self) -> Ordering {
        (&self.name, &self.id).cmp(&(&other.name, &other.id))
    }

    /// What it is, such as `running` or `privileged`, is found only whole.
    fn has(&self, word: &str) -> bool {
        let does = match self.state {
            ContainerState::Unspecified => "",
            ContainerState::Created => "created",
            ContainerState::Running => "running",
            ContainerState::Paused => "paused",
            ContainerState::Restarting => "restarting",
            ContainerState::Ended => "ended",
            ContainerState::Dead => "dead",
        };
        let all = [
            &self.name,
            &self.id,
            &self.image,
            &self.user,
            &self.command,
            &self.ports,
            &self.mounts,
            &self.shares,
            &self.capabilities,
            &self.devices,
            &self.security,
        ];
        does.eq_ignore_ascii_case(word)
            || self.privileged && word.eq_ignore_ascii_case("privileged")
            || all.iter().any(|t| within(t, word))
    }

    fn on(self, host: &str) -> InventoryItem {
        InventoryItem {
            container: Some(self),
            ..of(host)
        }
    }
}

fn of(host: &str) -> InventoryItem {
    InventoryItem {
        host: host.to_owned(),
        ..InventoryItem::default()
    }
}

/// Cuts `text` after `most` bytes, and makes spaces of what would break a
/// line in two.
fn tidy(text: &mut String, most: usize) {
    let end = cut(text, most).len();
    text.truncate(end);
    if text.chars().any(char::is_control) {
        let plain = text.chars().map(|c| if c.is_control() { ' ' } else { c });
        *text = plain.collect();
    }
}

/// Whether `word` is in `text`, whatever the capitals of letters in ASCII.
pub fn within(text: &str, word: &str) -> bool {
    let (text, word) = (text.as_bytes(), word.as_bytes());
    let Some(first) = word.first() else {
        return true;
    };
    // Most places are passed by after one byte.
    let begins = |t: &[u8]| t.first().is_some_and(|b| b.eq_ignore_ascii_case(first));
    text.windows(word.len())
        .any(|t| begins(t) && t.eq_ignore_ascii_case(word))
}

/// What `bytes`, an `Inventory`, says besides what is in it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Head {
    pub told: i64,
    pub left_out: u32,
}

/// Gives each field `tag` in `bytes` to `each`, as it is.
fn fields<'a>(
    bytes: &'a [u8],
    tag: u32,
    mut each: impl FnMut(&'a [u8]) -> Result<(), DecodeError>,
) -> Result<Head, DecodeError> {
    let mut head = Head::default();
    let mut reader = Reader::new(bytes);
    while !reader.is_empty() {
        match reader.key()? {
            (t, WireType::Len) if t == tag => each(reader.bytes()?)?,
            (TOLD, WireType::Varint) => head.told = reader.varint()?.cast_signed(),
            (LEFT_OUT, WireType::Varint) => {
                head.left_out = u32::try_from(reader.varint()?).unwrap_or(u32::MAX);
            }
            (_, wire) => reader.skip(wire)?,
        }
    }
    Ok(head)
}

/// Gives each `T` in `bytes` to `each`.
///
/// # Errors
/// If that is no `Inventory`.
pub fn each<T: Item>(bytes: &[u8], mut each: impl FnMut(T)) -> Result<Head, DecodeError> {
    fields(bytes, T::TAG, |b| {
        each(T::decode(b)?);
        Ok(())
    })
}

/// How many `T` are in `bytes`.
///
/// # Errors
/// If that is no `Inventory`.
pub fn count<T: Item>(bytes: &[u8]) -> Result<(usize, Head), DecodeError> {
    let mut n = 0;
    let head = fields(bytes, T::TAG, |_| {
        n += 1;
        Ok(())
    })?;
    Ok((n, head))
}

/// The list of `T` in `bytes`, in order.
fn list<T: Item>(bytes: &[u8]) -> Result<(Vec<T>, u32), String> {
    let (n, _) = count::<T>(bytes).map_err(malformed)?;
    if n > T::MOST {
        return Err(format!("more than {} {} on one host", T::MOST, T::WHAT));
    }
    let mut all = Vec::with_capacity(n);
    let head = each::<T>(bytes, |mut item| {
        item.clean();
        all.push(item);
    });
    let head = head.map_err(malformed)?;
    all.sort_by(T::order);
    all.dedup_by(|a, b| a.order(b) == Ordering::Equal);
    Ok((all, head.left_out))
}

/// The last field `tag` in `bytes`.
fn one<T: Message>(bytes: &[u8], tag: u32) -> Result<T, String> {
    if bytes.len() > MAX_ONE_BYTES {
        return Err(format!("more than {MAX_ONE_BYTES} bytes about one host"));
    }
    let mut last = T::default();
    let done = fields(bytes, tag, |b| {
        last = T::decode(b)?;
        Ok(())
    });
    done.map(|_| last).map_err(malformed)
}

fn malformed(_: DecodeError) -> String {
    "malformed inventory".to_owned()
}

/// What an agent sent as `part`.
///
/// # Errors
/// If it is none, or more than any host has.
pub fn take(part: InventoryPart, bytes: &[u8]) -> Result<Inventory, String> {
    let mut all = Inventory::default();
    match part {
        InventoryPart::System => all.system = Some(system(one(bytes, SYSTEM)?)),
        InventoryPart::Network => all.network = Some(network(one(bytes, NETWORK)?)),
        InventoryPart::Packages => (all.packages, all.left_out) = list(bytes)?,
        InventoryPart::Ports => (all.ports, all.left_out) = list(bytes)?,
        InventoryPart::Processes => (all.processes, all.left_out) = list(bytes)?,
        InventoryPart::Accounts => (all.accounts, all.left_out) = list(bytes)?,
        InventoryPart::Settings => (all.settings, all.left_out) = list(bytes)?,
        InventoryPart::Containers => (all.containers, all.left_out) = list(bytes)?,
        InventoryPart::Unspecified => return Err("say which part of the inventory it is".into()),
    }
    Ok(all)
}

fn system(mut s: System) -> System {
    for text in [
        &mut s.os,
        &mut s.os_id,
        &mut s.os_version,
        &mut s.kernel,
        &mut s.architecture,
        &mut s.cpu,
        &mut s.vendor,
        &mut s.model,
        &mut s.serial,
    ] {
        tidy(text, MAX_TEXT);
    }
    s.disks.truncate(MAX_INNER);
    for d in &mut s.disks {
        tidy(&mut d.name, MAX_TEXT);
        tidy(&mut d.model, MAX_TEXT);
    }
    s
}

fn network(mut n: Network) -> Network {
    n.interfaces.truncate(MAX_INNER);
    for i in &mut n.interfaces {
        tidy(&mut i.name, MAX_TEXT);
        tidy(&mut i.mac, MAX_TEXT);
        i.addresses.truncate(MAX_INNER);
        i.addresses.iter_mut().for_each(|a| tidy(a, MAX_TEXT));
    }
    for all in [&mut n.gateways, &mut n.dns_servers] {
        all.truncate(MAX_INNER);
        all.iter_mut().for_each(|a| tidy(a, MAX_TEXT));
    }
    n
}
