// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What the kernel was told to do and to leave.

use std::io;
use std::path::Path;

use super::super::read::{split, words};
use super::{At, Setting, in_order};

/// What is told of `/proc/sys`.
pub(super) const TOLD: &[&str] = &[
    "fs.protected_fifos",
    "fs.protected_hardlinks",
    "fs.protected_regular",
    "fs.protected_symlinks",
    "fs.suid_dumpable",
    "kernel.dmesg_restrict",
    "kernel.kptr_restrict",
    "kernel.randomize_va_space",
    "kernel.sysrq",
    "kernel.unprivileged_bpf_disabled",
    "kernel.yama.ptrace_scope",
    "net.ipv4.conf.all.accept_redirects",
    "net.ipv4.conf.all.accept_source_route",
    "net.ipv4.conf.all.forwarding",
    "net.ipv4.conf.all.log_martians",
    "net.ipv4.conf.all.rp_filter",
    "net.ipv4.conf.all.secure_redirects",
    "net.ipv4.conf.all.send_redirects",
    "net.ipv4.conf.default.accept_redirects",
    "net.ipv4.conf.default.accept_source_route",
    "net.ipv4.conf.default.rp_filter",
    "net.ipv4.conf.default.send_redirects",
    "net.ipv4.icmp_echo_ignore_broadcasts",
    "net.ipv4.icmp_ignore_bogus_error_responses",
    "net.ipv4.tcp_syncookies",
    "net.ipv6.conf.all.accept_redirects",
    "net.ipv6.conf.all.accept_source_route",
    "net.ipv6.conf.all.disable_ipv6",
    "net.ipv6.conf.default.accept_redirects",
    "net.ipv6.conf.default.accept_source_route",
];

/// Parts of the kernel that hardly anybody needs and that have been used to
/// break in, with where they are if they are there.
pub(super) const MODULES: &[(&str, &str)] = &[
    ("cramfs", "fs/cramfs/cramfs"),
    ("dccp", "net/dccp/dccp"),
    ("firewire-core", "drivers/firewire/firewire-core"),
    ("rds", "net/rds/rds"),
    ("sctp", "net/sctp/sctp"),
    ("tipc", "net/tipc/tipc"),
    ("usb-storage", "drivers/usb/storage/usb-storage"),
];

/// Where it is written down which are not to be loaded.
const BLOCKS: &[&str] = &[
    "etc/modprobe.d",
    "run/modprobe.d",
    "usr/lib/modprobe.d",
    "lib/modprobe.d",
];

const SECURE_BOOT: &str =
    "sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c";

pub fn write(at: &mut At<'_>) {
    for name in TOLD {
        let path = at.root.join("proc/sys").join(name.replace('.', "/"));
        let told = format!("sysctl.{name}");
        // What is there and may not be read is told as that. The reader does
        // not say which it was.
        match std::fs::File::open(&path) {
            Ok(_) => {
                let value = at.reader.start(&path).to_vec();
                at.tell(Setting {
                    name: &told,
                    value: &value,
                    ..Setting::default()
                });
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(_) => at.unread(&told, b""),
        }
    }
    let line = at.reader.start(&at.root.join("proc/cmdline")).to_vec();
    for word in words(&line) {
        let (key, value) = split(word, b'=');
        if key == b"mitigations" {
            at.tell(Setting {
                name: "kernel.mitigations",
                value,
                file: b"/proc/cmdline",
                only: b"",
            });
        }
    }
    // Four bytes about the variable, and then its one.
    match at.reader.start(&at.root.join(SECURE_BOOT)) {
        [_, _, _, _, on] => {
            let value: &[u8] = if *on == 1 { b"on" } else { b"off" };
            at.tell(Setting {
                name: "kernel.secure-boot",
                value,
                ..Setting::default()
            });
        }
        // It may end or begin with what looks like a space.
        _ => {
            if at.root.join(SECURE_BOOT).exists() {
                at.unread("kernel.secure-boot", b"");
            }
        }
    }
    modules(at);
}

fn modules(at: &mut At<'_>) {
    let release = at.reader.start(&at.root.join("proc/sys/kernel/osrelease"));
    let Ok(release) = std::str::from_utf8(release).map(str::to_owned) else {
        return;
    };
    let blocked = blocked(at);
    let below = at.root.join("lib/modules").join(release).join("kernel");
    // A container has the kernel of another, with no folder of its own.
    let is_known = below.is_dir();
    for (name, path) in MODULES {
        let ends = ["ko", "ko.zst", "ko.xz", "ko.gz"];
        let is_there = ends
            .iter()
            .any(|e| below.join(format!("{path}.{e}")).exists());
        let in_kernel = name.replace('-', "_");
        let is_loaded = at.root.join("sys/module").join(&in_kernel).exists();
        let value: &[u8] = if is_loaded {
            b"loaded"
        } else if !is_known {
            at.unread(&format!("module.{name}"), b"");
            continue;
        } else if !is_there {
            continue;
        } else if blocked.contains(&in_kernel) {
            b"blocked"
        } else {
            b"can be loaded"
        };
        at.tell(Setting {
            name: &format!("module.{name}"),
            value,
            ..Setting::default()
        });
    }
}

/// The modules that are not to be loaded.
fn blocked(at: &mut At<'_>) -> Vec<String> {
    let mut all = Vec::new();
    let mut names: Vec<std::ffi::OsString> = Vec::new();
    for dir in BLOCKS {
        for f in in_order(&at.root.join(dir), |n| n.ends_with(".conf")) {
            // One in a folder before stands for those of its name after.
            let name = Path::new(&f).file_name().unwrap_or_default().to_owned();
            if names.contains(&name) {
                continue;
            }
            names.push(name);
            let _ = at.reader.lines(&f, |l| {
                let mut words = words(l);
                let (what, which) = (words.next(), words.next());
                let ends = |w: &[u8]| w.ends_with(b"/false") || w.ends_with(b"/true");
                let is = what == Some(b"blacklist")
                    || (what == Some(b"install") && words.next().is_some_and(ends));
                if let Some(Ok(which)) = which.filter(|_| is).map(std::str::from_utf8) {
                    all.push(which.replace('-', "_"));
                }
                std::ops::ControlFlow::Continue(())
            });
        }
    }
    all
}
