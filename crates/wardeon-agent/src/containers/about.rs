// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! How a container is set up, as far as it says what the container can do to
//! its host.

use std::hash::{DefaultHasher, Hash, Hasher};
use std::path::{Path, PathBuf};

use wardeon_core::json::{self, Spare, Value};

use super::tell::{Ask, cut};

/// The most volumes that are asked about for one container.
const MAX_VOLUMES: usize = 256;
/// The most bytes of one list that are told.
pub const MAX_LIST_BYTES: usize = 1024;
/// And of one part of it.
const MAX_PART_BYTES: usize = 300;

/// What there is to say of one container.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct About {
    /// The command that looks whether it is well, which Docker runs in it
    /// every few seconds.
    pub health: Option<u64>,
    /// It may do what the host may.
    pub privileged: bool,
    /// What of the host's files it has, each as `/there:/here`, with `:ro` if
    /// it may only read them.
    pub mounts: String,
    /// What it shares with the host: `network`, `pid`, `ipc`.
    pub shares: String,
    /// The rights it has beyond the usual ones.
    pub capabilities: String,
    /// The host's devices it has.
    pub devices: String,
    /// What holds it in and was changed, such as `seccomp=unconfined`.
    pub security: String,
}

/// What a command is known by.
pub fn mark(command: &str) -> u64 {
    let mut h = DefaultHasher::new();
    command.trim_end().hash(&mut h);
    h.finish()
}

impl About {
    /// What Docker says of the container `id`. `None` if it says nothing, as
    /// of one that is gone.
    pub fn of(id: &str, docker: &impl Ask) -> Option<About> {
        // It goes into the line that asks.
        if id.is_empty() || id.len() > 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        About::read(&docker.ask(&format!("/containers/{id}/json"))?, docker)
    }

    fn read(text: &str, docker: &impl Ask) -> Option<About> {
        let mut about = About::default();
        let (mut shell, mut test) = (None, None);
        let whole = json::object(text, false, &mut Spare::default(), |name, value| {
            match (name, value) {
                ("HostConfig.Privileged", Value::Bool(yes)) => about.privileged = yes,
                ("HostConfig.NetworkMode", Value::Text("host")) => {
                    add(&mut about.shares, "network");
                }
                ("HostConfig.PidMode", Value::Text("host")) => add(&mut about.shares, "pid"),
                ("HostConfig.IpcMode", Value::Text("host")) => add(&mut about.shares, "ipc"),
                ("HostConfig.CapAdd", Value::Raw(list)) => {
                    let mut all = Vec::new();
                    each(list, |c| {
                        let c = c.to_ascii_uppercase();
                        all.push(c.strip_prefix("CAP_").unwrap_or(&c).to_owned());
                    });
                    fill(&mut about.capabilities, all);
                }
                ("HostConfig.SecurityOpt", Value::Raw(list)) => {
                    let mut all = Vec::new();
                    each(list, |o| {
                        // A profile of one's own is given whole.
                        let own = o.starts_with("seccomp={");
                        all.push(if own { "seccomp=own" } else { o }.to_owned());
                    });
                    fill(&mut about.security, all);
                }
                ("HostConfig.Devices", Value::Raw(list)) => {
                    let devices = json::items(list).flatten();
                    let all = devices.map(|d| texts(d, ["PathOnHost"]).concat());
                    fill(&mut about.devices, all.collect());
                }
                ("Mounts", Value::Raw(list)) => mounts(list, docker, &mut about.mounts),
                ("Config.Shell", Value::Raw(list)) => shell = Some(list),
                ("Config.Healthcheck.Test", Value::Raw(list)) => test = Some(list),
                _ => {}
            }
        });
        whole.ok()?;
        about.health = health(test, shell);
        Some(about)
    }
}

/// The command that `test` is once Docker runs it, as its events have it.
fn health(test: Option<&str>, shell: Option<&str>) -> Option<u64> {
    let mut all = Vec::new();
    each(test?, |t| all.push(t.to_owned()));
    let (kind, command) = all.split_first()?;
    let mut line = Vec::new();
    match kind.as_str() {
        "CMD" => {}
        "CMD-SHELL" => {
            if let Some(shell) = shell {
                each(shell, |s| line.push(s.to_owned()));
            }
            if line.is_empty() {
                line.extend(["/bin/sh".to_owned(), "-c".to_owned()]);
            }
        }
        _ => return None,
    }
    line.extend_from_slice(command);
    Some(mark(&line.join(" ")))
}

/// Adds the files of the host in the list of mounts `list` to `into`.
fn mounts(list: &str, docker: &impl Ask, into: &mut String) {
    let mut all = Vec::new();
    let mut volumes = 0;
    for m in json::items(list).flatten() {
        let [kind, name, source, target] = texts(m, ["Type", "Name", "Source", "Destination"]);
        let from = match kind.as_str() {
            "bind" => source,
            // One may be made that is a folder of the host all the same.
            "volume" if volumes < MAX_VOLUMES => {
                volumes += 1;
                match device(&name, docker) {
                    Some(d) => d,
                    None => continue,
                }
            }
            _ => continue,
        };
        let mut writable = false;
        let _ = json::object(m, true, &mut Spare::default(), |name, value| {
            writable |= name == "RW" && value == Value::Bool(true);
        });
        // The one way to write it: a volume may have `//` or `/.` for the root.
        let short = |p: &str| -> PathBuf { Path::new(p).components().collect() };
        let (from, target) = (short(&from), short(&target));
        let only = if writable { "" } else { ":ro" };
        all.push(format!("{}:{}{only}", from.display(), target.display()));
    }
    fill(into, all);
}

/// Puts `all` into a list, each once. Who sets a container up may name many
/// things, and the short ones matter most: `/` and what is near it, and the
/// options that turn something off. The others must leave room for them.
fn fill(list: &mut String, mut all: Vec<String>) {
    all.sort_by(|a, b| (a.len(), a).cmp(&(b.len(), b)));
    all.dedup();
    for part in all {
        add(list, &part);
    }
}

/// What of the host the volume `name` is, if it is not one of Docker's own.
fn device(name: &str, docker: &impl Ask) -> Option<String> {
    let plain = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-');
    // Docker gives one without a name 64 digits, and no device.
    let usual = name.len() == 64 && name.bytes().all(|b| b.is_ascii_hexdigit());
    if usual || name.is_empty() || name.len() > 255 || !name.bytes().all(plain) {
        return None;
    }
    let text = docker.ask(&format!("/volumes/{name}"))?;
    let mut device = None;
    json::object(&text, false, &mut Spare::default(), |name, value| {
        if let ("Options.device", Value::Text(d)) = (name, value) {
            device = Some(d.to_owned());
        }
    })
    .ok()?;
    device.filter(|d| d.starts_with('/'))
}

/// The members of `object` with these names, as far as they are texts.
fn texts<const N: usize>(object: &str, names: [&str; N]) -> [String; N] {
    let mut all = [const { String::new() }; N];
    let _ = json::object(object, true, &mut Spare::default(), |name, value| {
        let to = names.iter().zip(&mut all).find(|(n, _)| **n == name);
        if let (Some((_, to)), Value::Text(v)) = (to, value) {
            v.clone_into(to);
        }
    });
    all
}

/// Gives each text in `list` to `f`.
fn each(list: &str, mut f: impl FnMut(&str)) {
    let mut text = String::new();
    for item in json::items(list).flatten() {
        text.clear();
        if json::string(item, &mut text).is_ok() {
            f(&text);
        }
    }
}

/// Adds `part` to a list with commas.
fn add(list: &mut String, part: &str) {
    let part = cut(part, MAX_PART_BYTES);
    if part.is_empty() || list.len() + part.len() + 2 > MAX_LIST_BYTES {
        return;
    }
    if !list.is_empty() {
        list.push_str(", ");
    }
    // What is between two commas is one part, whoever named it.
    list.extend(part.chars().map(|c| if c == ',' { ';' } else { c }));
}
