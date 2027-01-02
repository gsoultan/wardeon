// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Who may read and change the files that decide who can do what.

use std::collections::HashMap;
use std::ops::ControlFlow;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use super::super::accounts::{NO_SHELLS, fields};
use super::super::read::{number, words};
use super::{At, Setting, in_order};

/// The files of each kind.
pub(super) const FILES: &[(&str, &[&str])] = &[
    (
        "accounts",
        &["etc/passwd", "etc/passwd-", "etc/group", "etc/group-"],
    ),
    (
        "passwords",
        &["etc/shadow", "etc/shadow-", "etc/gshadow", "etc/gshadow-"],
    ),
    ("sudo", &["etc/sudoers"]),
    ("ssh", &["etc/ssh/sshd_config"]),
    (
        "cron",
        &[
            "etc/crontab",
            "etc/cron.d",
            "etc/cron.hourly",
            "etc/cron.daily",
            "etc/cron.weekly",
            "etc/cron.monthly",
        ],
    ),
    ("start", &["boot/grub/grub.cfg", "boot/grub2/grub.cfg"]),
    ("trusted-hosts", &["etc/hosts.equiv", "root/.rhosts"]),
];

/// The most homes that are looked at.
const MAX_HOMES: usize = 200;

/// Where a file is not on a disk of this host. Looking there may take for
/// ever, and is none of its settings.
const AWAY: &[&[u8]] = &[
    b"9p",
    b"afs",
    b"autofs",
    b"ceph",
    b"cifs",
    b"davfs",
    b"glusterfs",
    b"lustre",
    b"nfs",
    b"nfs4",
    b"smb3",
];

/// Is told of each folder that programs come and go in, and how it is
/// mounted.
pub(super) const MOUNTS: &[(&str, &str)] = &[
    ("/dev/shm", "mount.shm"),
    ("/tmp", "mount.tmp"),
    ("/var/tmp", "mount.var-tmp"),
];

pub fn write(at: &mut At<'_>) {
    let groups = groups(at);
    for (kind, files) in FILES {
        for f in *files {
            file(at, kind, &at.root.join(f), &groups);
        }
    }
    let is_key = |n: &str| n.starts_with("ssh_host_") && n.ends_with("_key");
    for key in in_order(&at.root.join("etc/ssh"), is_key) {
        file(at, "ssh-keys", &key, &groups);
    }
    let of_sudo = |n: &str| !n.contains('.') && !n.ends_with('~');
    for f in in_order(&at.root.join("etc/sudoers.d"), of_sudo) {
        file(at, "sudo", &f, &groups);
    }
    let away = mounts(at);
    homes(at, &away, &groups);
}

fn groups(at: &mut At<'_>) -> HashMap<u64, Vec<u8>> {
    let mut all = HashMap::new();
    let _ = at.reader.lines(&at.root.join("etc/group"), |l| {
        if let Some([name, _, id]) = fields(l)
            && let Some(id) = number(id)
        {
            all.entry(id).or_insert_with(|| name.to_vec());
        }
        ControlFlow::Continue(())
    });
    all
}

/// Tells who has the file at `path` and who may do what with it.
fn file(at: &mut At<'_>, kind: &str, path: &Path, groups: &HashMap<u64, Vec<u8>>) {
    let Ok(m) = std::fs::metadata(path) else {
        return;
    };
    let called = at.called(path);
    let names = at.names;
    let owner = names.of(m.uid().into());
    let gid = u64::from(m.gid());
    let number = gid.to_string();
    let group = groups.get(&gid).map_or(number.as_bytes(), Vec::as_slice);
    let mode = format!("{:04o}", m.mode() & 0o7777);
    for (what, value) in [
        ("mode", mode.as_bytes()),
        ("owner", owner.as_ref()),
        ("group", group),
    ] {
        at.tell(Setting {
            name: &format!("file.{kind}.{what}"),
            value,
            file: &called,
            only: b"",
        });
    }
}

/// Tells how the folders for everybody are mounted, and gives the places that
/// are not of this host.
fn mounts(at: &mut At<'_>) -> Vec<Vec<u8>> {
    // Of the first process, for this one has folders of its own.
    let path = at.root.join("proc/1/mounts");
    let mut away = Vec::new();
    let mut found: HashMap<&str, Vec<u8>> = HashMap::new();
    let read = at.reader.lines(&path, |l| {
        let mut words = words(l).skip(1);
        if let (Some(place), Some(kind), Some(how)) = (words.next(), words.next(), words.next()) {
            if AWAY.contains(&kind) || kind.starts_with(b"fuse") {
                away.push(place.to_vec());
            }
            if let Some((_, name)) = MOUNTS.iter().find(|(p, _)| p.as_bytes() == place) {
                // One on top of another is the one that is seen.
                found.insert(name, how.to_vec());
            }
        }
        ControlFlow::Continue(())
    });
    for (place, name) in MOUNTS {
        if read.is_err() {
            at.unread(name, b"");
        } else if let Some(how) = found.get(name) {
            at.tell(Setting {
                name,
                value: how,
                file: place.as_bytes(),
                only: b"",
            });
        }
    }
    away
}

/// Tells of the homes of those who can sign in, and of the keys that open
/// their accounts.
fn homes(at: &mut At<'_>, away: &[Vec<u8>], groups: &HashMap<u64, Vec<u8>>) {
    let mut homes: Vec<(Vec<u8>, PathBuf)> = Vec::new();
    let _ = at.reader.lines(&at.root.join("etc/passwd"), |l| {
        let Some([name, _, _, _, _, home, shell]) = fields(l) else {
            return ControlFlow::Continue(());
        };
        let shell = shell.rsplit(|b| *b == b'/').next().unwrap_or_default();
        let is_away = away.iter().any(|place| {
            let inside = home.strip_prefix(place.as_slice());
            inside.is_some_and(|r| r.is_empty() || r.starts_with(b"/"))
        });
        let inside = home.strip_prefix(b"/").filter(|h| !h.is_empty());
        if let Some(inside) = inside.and_then(|h| std::str::from_utf8(h).ok())
            && !NO_SHELLS.contains(&shell)
            && !is_away
        {
            homes.push((name.to_vec(), at.root.join(inside)));
        }
        if homes.len() < MAX_HOMES {
            ControlFlow::Continue(())
        } else {
            ControlFlow::Break(())
        }
    });
    for (who, home) in homes {
        for (kind, path) in [
            ("home", home.clone()),
            ("ssh-logins", home.join(".ssh")),
            ("ssh-logins", home.join(".ssh/authorized_keys")),
        ] {
            let Ok(m) = std::fs::metadata(&path) else {
                continue;
            };
            let called = at.called(&path);
            let names = at.names;
            let owner = names.of(m.uid().into());
            at.tell(Setting {
                name: &format!("file.{kind}.mode"),
                value: format!("{:04o}", m.mode() & 0o7777).as_bytes(),
                file: &called,
                only: &who,
            });
            // Its own or root's is right, so only another's is told.
            if owner.as_ref() != who && m.uid() != 0 {
                at.tell(Setting {
                    name: &format!("file.{kind}.another-owner"),
                    value: &owner,
                    file: &called,
                    only: &who,
                });
            }
        }
        if home.join(".rhosts").exists() {
            file(at, "trusted-hosts", &home.join(".rhosts"), groups);
        }
    }
}
