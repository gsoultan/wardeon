// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What protects this host and is turned on, and what is on it that should
//! not be.

use std::collections::BTreeSet;
use std::ops::ControlFlow;

use super::super::read::split;
use super::{At, Setting, in_order};

/// What systemd starts by itself, by what it is for.
pub(super) const SERVICES: &[(&str, &[&str])] = &[
    ("service.audit", &["auditd.service"]),
    (
        "service.clock",
        &[
            "chrony.service",
            "chronyd.service",
            "ntp.service",
            "ntpd.service",
            "ntpsec.service",
            "openntpd.service",
            "systemd-timesyncd.service",
        ],
    ),
    (
        "service.firewall",
        &[
            "firewalld.service",
            "iptables.service",
            "netfilter-persistent.service",
            "nftables.service",
            "shorewall.service",
            "SuSEfirewall2.service",
        ],
    ),
    (
        "service.logs",
        &["rsyslog.service", "syslog-ng.service", "syslog.service"],
    ),
    (
        "service.updates",
        &[
            "dnf-automatic-install.timer",
            "dnf-automatic.timer",
            "dnf5-automatic.timer",
            "os-update.timer",
            "transactional-update.timer",
            "yum-cron.service",
        ],
    ),
];

/// Servers that send passwords as they are typed, or ask for none.
const OPEN: &[(&str, &[&str])] = &[
    ("finger", &["usr/sbin/in.fingerd", "usr/sbin/fingerd"]),
    ("nis", &["usr/sbin/ypserv"]),
    ("rsh", &["usr/sbin/in.rshd", "usr/sbin/in.rlogind"]),
    ("telnet", &["usr/sbin/in.telnetd", "usr/sbin/telnetd"]),
    ("tftp", &["usr/sbin/in.tftpd", "usr/sbin/atftpd"]),
];

pub fn write(at: &mut At<'_>) {
    if at.root.join("run/systemd/system").is_dir() {
        at.tell(Setting {
            name: "systemd.there",
            value: b"yes",
            ..Setting::default()
        });
    }
    let started = started(at);
    for (name, units) in SERVICES {
        for unit in units.iter().filter(|u| started.contains(**u)) {
            at.tell(Setting {
                name,
                value: unit.as_bytes(),
                ..Setting::default()
            });
        }
    }
    ufw(at);
    apt(at);
    journal(at);
    confined(at);
    for (what, programs) in OPEN {
        if let Some(p) = programs
            .iter()
            .map(|p| at.root.join(p))
            .find(|p| p.exists())
        {
            let file = at.called(&p);
            at.tell(Setting {
                name: "server.open",
                value: what.as_bytes(),
                file: &file,
                only: b"",
            });
        }
    }
}

/// The units that are started with the system, or by another that is.
fn started(at: &At<'_>) -> BTreeSet<String> {
    let mut all = BTreeSet::new();
    let of_group = |n: &str| n.ends_with(".wants") || n.ends_with(".requires");
    for dir in [
        "etc/systemd/system",
        "usr/lib/systemd/system",
        "lib/systemd/system",
    ] {
        for group in in_order(&at.root.join(dir), of_group) {
            let units = in_order(&group, |_| true).into_iter();
            all.extend(units.filter_map(|u| Some(u.file_name()?.to_str()?.to_owned())));
        }
    }
    // One that leads nowhere is turned off, whoever wants it.
    all.retain(|u| {
        let over = at.root.join("etc/systemd/system").join(u);
        std::fs::read_link(over).map_or(true, |to| to != std::path::Path::new("/dev/null"))
    });
    all
}

/// Whether the firewall of Ubuntu is on. Its service always is.
fn ufw(at: &mut At<'_>) {
    let path = at.root.join("etc/ufw/ufw.conf");
    let mut is_on = false;
    let _ = at.reader.lines(&path, |l| {
        let (key, value) = split(l, b'=');
        if key.trim_ascii() == b"ENABLED" {
            is_on = value.trim_ascii().eq_ignore_ascii_case(b"yes");
        }
        ControlFlow::Continue(())
    });
    if is_on {
        let file = at.called(&path);
        at.tell(Setting {
            name: "service.firewall",
            value: b"ufw",
            file: &file,
            only: b"",
        });
    }
}

/// Whether Debian or Ubuntu updates itself.
fn apt(at: &mut At<'_>) {
    let dir = at.root.join("etc/apt");
    let mut files = in_order(&dir.join("apt.conf.d"), |n| {
        // As apt does: an end of another kind is a copy.
        !n.contains('.') || n.ends_with(".conf")
    });
    files.push(dir.join("apt.conf"));
    let mut found = None;
    for f in &files {
        let _ = at.reader.lines(f, |l| {
            let line = l.trim_ascii();
            if let Some(rest) = line.strip_prefix(b"APT::Periodic::Unattended-Upgrade") {
                let value = rest.trim_ascii().trim_ascii_end();
                let value = value.strip_suffix(b";").unwrap_or(value).trim_ascii();
                let is_on = !matches!(value, b"\"0\"" | b"0" | b"\"\"" | b"");
                found = is_on.then(|| f.clone());
            }
            ControlFlow::Continue(())
        });
    }
    let program = at.root.join("usr/bin/unattended-upgrade");
    if let Some(f) = found.filter(|_| program.exists()) {
        let file = at.called(&f);
        at.tell(Setting {
            name: "service.updates",
            value: b"unattended-upgrades",
            file: &file,
            only: b"",
        });
    }
}

/// Whether the journal outlives a restart.
fn journal(at: &mut At<'_>) {
    let dir = at.root.join("etc/systemd");
    let mut files = vec![dir.join("journald.conf")];
    files.extend(in_order(&dir.join("journald.conf.d"), |n| {
        n.ends_with(".conf")
    }));
    let mut storage = b"auto".to_vec();
    for f in &files {
        let _ = at.reader.lines(f, |l| {
            let (key, value) = split(l, b'=');
            if key.trim_ascii() == b"Storage" {
                storage = value.trim_ascii().to_ascii_lowercase();
            }
            ControlFlow::Continue(())
        });
    }
    let kept = at.root.join("var/log/journal");
    if storage == b"persistent" || (storage == b"auto" && kept.is_dir()) {
        at.tell(Setting {
            name: "service.logs",
            value: b"systemd-journald",
            file: b"/var/log/journal",
            only: b"",
        });
    }
}

/// What keeps programs to what they are for.
fn confined(at: &mut At<'_>) {
    let enforce = at.root.join("sys/fs/selinux/enforce");
    let value: &[u8] = match at.reader.start(&enforce) {
        b"1" => b"selinux",
        b"0" => b"selinux, which only watches",
        _ => {
            let on = at.root.join("sys/module/apparmor/parameters/enabled");
            if at.reader.start(&on) != b"Y" {
                return;
            }
            b"apparmor"
        }
    };
    at.tell(Setting {
        name: "service.confinement",
        value,
        ..Setting::default()
    });
}
