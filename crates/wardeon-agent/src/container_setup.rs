// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! How a container is set up, as far as it says what the container can do to
//! its host.

use std::fs::File;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};

use wardeon_core::json::{self, Spare, Value};

/// Who knows more of a container.
pub trait Ask {
    /// The answer to `GET what`, if there is one.
    fn ask(&self, what: &str) -> Option<String>;
}

/// `text` up to `most` bytes.
#[must_use]
pub fn cut(text: &str, most: usize) -> &str {
    if text.len() <= most {
        return text;
    }
    let end = (0..=most).rev().find(|i| text.is_char_boundary(*i));
    text.get(..end.unwrap_or(0)).unwrap_or("")
}

/// What the file at `path` says, if that is no more than `most` bytes.
///
/// # Errors
/// If it is more, or cannot be read.
pub fn small(path: &Path, most: u64) -> io::Result<String> {
    let mut text = String::new();
    let n = File::open(path)?.take(most + 1).read_to_string(&mut text)?;
    if n as u64 > most {
        return Err(io::ErrorKind::FileTooLarge.into());
    }
    Ok(text)
}

/// The most volumes that are asked about for one container.
const MAX_VOLUMES: usize = 256;
/// The most bytes of one list that are told.
pub const MAX_LIST_BYTES: usize = 1024;
/// And of one part of it.
const MAX_PART_BYTES: usize = 300;
/// What Docker keeps of a volume.
const MAX_VOLUME_BYTES: u64 = 64 * 1024;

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
#[must_use]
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
                ("Mounts", Value::Raw(list)) => {
                    let mut device = |name: &str| device(name, docker);
                    let all = json::items(list).flatten();
                    mounts(all, &mut device, &mut about.mounts);
                }
                ("Config.Shell", Value::Raw(list)) => shell = Some(list),
                ("Config.Healthcheck.Test", Value::Raw(list)) => test = Some(list),
                _ => {
                    if let Some(name) = name.strip_prefix("HostConfig.") {
                        about.host(name, value);
                    }
                }
            }
        });
        whole.ok()?;
        about.implied();
        about.health = health(test, shell);
        Some(about)
    }

    /// The same from Docker's own files, without its health: `host` is what the
    /// one about its host says, and `points` the object with its mounts. What
    /// volumes there are is in the folder `volumes`.
    #[must_use]
    pub fn of_files(host: &str, points: Option<&str>, volumes: &Path) -> About {
        let mut about = About::default();
        let _ = json::object(host, true, &mut Spare::default(), |name, value| {
            about.host(name, value);
        });
        let mut all = Vec::new();
        if let Some(points) = points {
            let _ = json::object(points, true, &mut Spare::default(), |_, value| {
                if let Value::Raw(m) = value {
                    all.push(m);
                }
            });
        }
        let mut device = |name: &str| {
            let text = small(&volumes.join(name).join("opts.json"), MAX_VOLUME_BYTES).ok()?;
            texts(&text, ["MountDevice"]).into_iter().next()
        };
        mounts(all.into_iter(), &mut device, &mut about.mounts);
        about.implied();
        about
    }

    /// Leaves out what Docker itself adds to one that is privileged or shares
    /// its processes, as nobody asked for it.
    fn implied(&mut self) {
        let shares = |what| self.shares.split(", ").any(|s| s == what);
        if self.privileged || shares("pid") || shares("ipc") {
            let asked = self.security.split(", ").filter(|o| *o != "label=disable");
            self.security = asked.collect::<Vec<_>>().join(", ");
        }
    }

    /// Takes one of the things its host was asked for.
    fn host(&mut self, name: &str, value: Value<'_, '_>) {
        match (name, value) {
            ("Privileged", Value::Bool(yes)) => self.privileged = yes,
            ("NetworkMode", Value::Text("host")) => add(&mut self.shares, "network"),
            ("PidMode", Value::Text("host")) => add(&mut self.shares, "pid"),
            ("IpcMode", Value::Text("host")) => add(&mut self.shares, "ipc"),
            ("CapAdd", Value::Raw(list)) => {
                let mut all = Vec::new();
                each(list, |c| {
                    let c = c.to_ascii_uppercase();
                    all.push(c.strip_prefix("CAP_").unwrap_or(&c).to_owned());
                });
                fill(&mut self.capabilities, all);
            }
            ("SecurityOpt", Value::Raw(list)) => {
                let mut all = Vec::new();
                each(list, |o| {
                    // A profile of one's own is given whole.
                    let own = o.starts_with("seccomp={");
                    all.push(if own { "seccomp=own" } else { o }.to_owned());
                });
                fill(&mut self.security, all);
            }
            ("Devices", Value::Raw(list)) => {
                let devices = json::items(list).flatten();
                let all = devices.map(|d| texts(d, ["PathOnHost"]).concat());
                fill(&mut self.devices, all.collect());
            }
            _ => {}
        }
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

/// Adds the files of the host in `mounts`, each an object, to `into`. `device`
/// says what a volume is.
fn mounts<'a>(
    mounts: impl Iterator<Item = &'a str>,
    device: &mut dyn FnMut(&str) -> Option<String>,
    into: &mut String,
) {
    let mut all = Vec::new();
    let mut volumes = 0;
    for m in mounts {
        let [kind, name, source, target] = texts(m, ["Type", "Name", "Source", "Destination"]);
        let from = match kind.as_str() {
            "bind" => source,
            // One may be made that is a folder of the host all the same.
            "volume" if volumes < MAX_VOLUMES && may_be_more(&name) => {
                volumes += 1;
                match device(&name).filter(|d| d.starts_with('/')) {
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

/// Whether the volume `name` may be something of the host, and its name can be
/// asked for.
fn may_be_more(name: &str) -> bool {
    let plain = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-');
    // Docker gives one without a name 64 digits, and no device.
    let usual = name.len() == 64 && name.bytes().all(|b| b.is_ascii_hexdigit());
    !usual && !name.starts_with('.') && (1..=255).contains(&name.len()) && name.bytes().all(plain)
}

/// What of the host the volume `name` is, if it is not one of Docker's own.
fn device(name: &str, docker: &impl Ask) -> Option<String> {
    let text = docker.ask(&format!("/volumes/{name}"))?;
    let mut device = None;
    json::object(&text, false, &mut Spare::default(), |name, value| {
        if let ("Options.device", Value::Text(d)) = (name, value) {
            device = Some(d.to_owned());
        }
    })
    .ok()?;
    device
}

/// The members of `object` with these names, as far as they are texts.
#[must_use]
pub fn texts<const N: usize>(object: &str, names: [&str; N]) -> [String; N] {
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
