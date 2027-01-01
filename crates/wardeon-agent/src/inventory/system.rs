// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What this host is: its system and the machine under it.

use std::ops::ControlFlow;
use std::path::Path;

use super::SYSTEM;
use super::body::Body;
use super::read::{Reader, number, split, words};

const MAX_DISKS: usize = 64;

/// Disks that are none: files, memory, and what is made of other disks.
const NO_DISKS: &[&str] = &["loop", "ram", "zram", "dm-", "sr", "fd", "nbd", "md"];

const NANOS: u64 = 1_000_000_000;
/// In which the kernel counts a disk, whatever the disk does.
const SECTOR: u64 = 512;

/// The value of `name` in the lines of a file, of which each is the name,
/// `at`, and the value, perhaps in quotes.
fn value(reader: &mut Reader, path: &Path, name: &[u8], at: u8) -> Vec<u8> {
    let mut found = Vec::new();
    let _ = reader.lines(path, |l| {
        let (key, value) = split(l, at);
        if key.trim_ascii() != name {
            return ControlFlow::Continue(());
        }
        let value = value.trim_ascii();
        let bare = value
            .strip_prefix(b"\"")
            .and_then(|v| v.strip_suffix(b"\""));
        found = bare.unwrap_or(value).to_vec();
        ControlFlow::Break(())
    });
    found
}

/// How many numbers are in `0-3,8`.
fn how_many(list: &[u8]) -> u64 {
    let ranges = list.split(|b| *b == b',').filter_map(|r| {
        let (from, to) = split(r, b'-');
        let from = number(from)?;
        let to = number(to).unwrap_or(from);
        Some(to.checked_sub(from)?.saturating_add(1))
    });
    ranges.fold(0, u64::saturating_add)
}

/// Writes it.
pub fn write(root: &Path, reader: &mut Reader, to: &mut Body) {
    let release = ["etc/os-release", "usr/lib/os-release"].map(|f| root.join(f));
    let release = release.iter().find(|f| f.exists());
    let mut of = |name: &[u8]| release.map_or_else(Vec::new, |f| value(reader, f, name, b'='));
    let (os, id, version) = (of(b"PRETTY_NAME"), of(b"ID"), of(b"VERSION_ID"));
    let proc = root.join("proc");
    let cpu = value(reader, &proc.join("cpuinfo"), b"model name", b':');
    let memory = value(reader, &proc.join("meminfo"), b"MemTotal", b':');
    let memory = words(&memory).next().and_then(number).unwrap_or(0);
    let started = super::processes::started(&proc, reader);
    let disks = disks(&root.join("sys/block"), reader);
    to.item(SYSTEM, 1, |s| {
        s.text(1, &os);
        s.text(2, &id);
        s.text(3, &version);
        s.text(4, reader.start(&proc.join("sys/kernel/osrelease")));
        s.text(5, std::env::consts::ARCH.as_bytes());
        s.text(6, &cpu);
        s.number(
            7,
            how_many(reader.start(&root.join("sys/devices/system/cpu/online"))),
        );
        s.number(8, memory.saturating_mul(1024));
        let machine = root.join("sys/class/dmi/id");
        s.text(9, said(reader.start(&machine.join("sys_vendor"))));
        let model = said(reader.start(&machine.join("product_name")));
        if model.is_empty() {
            // A board without such a table, as those with an ARM processor.
            let board = reader.start(&root.join("proc/device-tree/model"));
            s.text(10, split(board, 0).0);
        } else {
            s.text(10, model);
        }
        s.text(11, said(reader.start(&machine.join("product_serial"))));
        s.number(12, started.saturating_mul(NANOS));
        for (name, model, bytes) in &disks {
            s.item(13, |d| {
                d.text(1, name.as_bytes());
                d.text(2, model);
                d.number(3, *bytes);
            });
        }
    });
}

/// `text`, unless it is what makers leave there who have nothing to say.
fn said(text: &[u8]) -> &[u8] {
    const NOTHING: &[&[u8]] = &[
        b"to be filled by o.e.m.",
        b"system manufacturer",
        b"system product name",
        b"system serial number",
        b"default string",
        b"not specified",
        b"none",
        b"0",
    ];
    if NOTHING.iter().any(|n| n.eq_ignore_ascii_case(text)) {
        return b"";
    }
    text
}

fn disks(dir: &Path, reader: &mut Reader) -> Vec<(String, Vec<u8>, u64)> {
    let listed = std::fs::read_dir(dir).into_iter().flatten().flatten();
    let mut all: Vec<_> = listed
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| !NO_DISKS.iter().any(|d| n.starts_with(d)))
        .filter_map(|name| {
            let sectors = number(reader.start(&dir.join(&name).join("size")))?;
            let model = reader.start(&dir.join(&name).join("device/model")).to_vec();
            (sectors > 0).then(|| (name, model, sectors.saturating_mul(SECTOR)))
        })
        .collect();
    all.sort_unstable();
    all.truncate(MAX_DISKS);
    all
}
