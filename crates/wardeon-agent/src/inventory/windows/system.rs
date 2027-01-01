// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What this host is: its Windows and the machine under it.

use std::time::{SystemTime, UNIX_EPOCH};

use wardeon_windows::machine;
use wardeon_windows::registry::Room;

use super::body::Body;
use super::smbios;
use super::{SYSTEM, said};

const MAX_DISKS: u32 = 64;

const VERSION: &str = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion";
const PROCESSORS: &str = r"HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor";

/// The first Windows 11. It still says that it is Windows 10.
const ELEVEN: u64 = 22_000;

/// How far two looks at the clock may say that this host was started at
/// different times, in nanoseconds: whoever sets the clock starts no host.
const SAME: i64 = 120_000_000_000;

/// What it calls itself: the `product`, and which one of it.
fn os(product: &str, build: u64, release: &str) -> String {
    let name = match product.strip_prefix("Windows 10") {
        Some(rest) if build >= ELEVEN => format!("Windows 11{rest}"),
        _ => product.to_owned(),
    };
    format!("{name} {release}").trim().to_owned()
}

/// When this host was started, if `before` is what was said the last time.
fn started(before: i64) -> i64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    let at = now.ok().and_then(|n| n.checked_sub(machine::up()));
    let at = at.and_then(|a| i64::try_from(a.as_nanos()).ok());
    at.filter(|a| (a - before).abs() > SAME).unwrap_or(before)
}

/// Writes it. `since` is when this host was started, as it was told before.
pub fn write(since: &mut i64, room: &mut Room, to: &mut Body) {
    let (mut name, mut version) = (String::new(), String::new());
    if let Ok(key) = room.open(VERSION) {
        let text = |room: &mut Room, name| key.text(room, name).unwrap_or_default();
        let number = |room: &mut Room, name| key.number(room, name).unwrap_or(0);
        let build = text(room, "CurrentBuildNumber");
        let release = Some(text(room, "DisplayVersion")).filter(|r| !r.is_empty());
        let release = release.unwrap_or_else(|| text(room, "ReleaseId"));
        name = os(
            &text(room, "ProductName"),
            build.parse().unwrap_or(0),
            &release,
        );
        let (major, minor) = (
            number(room, "CurrentMajorVersionNumber"),
            number(room, "CurrentMinorVersionNumber"),
        );
        version = format!("{major}.{minor}.{build}.{}", number(room, "UBR"));
    }
    let (mut cpu, mut cpus) = (String::new(), 0);
    if let Ok(key) = room.open(PROCESSORS) {
        let _ = key.keys(room, |_| {
            cpus += 1;
            true
        });
        let first = room.open(&format!(r"{PROCESSORS}\0")).ok();
        cpu = first
            .and_then(|k| k.text(room, "ProcessorNameString"))
            .unwrap_or_default();
    }
    *since = started(*since);
    let it = smbios::machine(&machine::table()).unwrap_or_default();
    let disks = (0..MAX_DISKS).filter_map(|n| Some((n, machine::disk(n).ok()?)));
    to.item(SYSTEM, 1, |s| {
        s.text(1, name.as_bytes());
        s.text(2, b"windows");
        s.text(3, version.as_bytes());
        s.text(4, version.as_bytes());
        s.text(5, std::env::consts::ARCH.as_bytes());
        s.text(6, cpu.trim().as_bytes());
        s.number(7, cpus);
        s.number(8, machine::memory().unwrap_or(0));
        s.text(9, said(it.vendor.as_bytes()));
        s.text(10, said(it.model.as_bytes()));
        s.text(11, said(it.serial.as_bytes()));
        s.number(12, u64::try_from(*since).unwrap_or(0));
        for (n, disk) in disks.filter(|(_, d)| d.bytes > 0) {
            s.item(13, |d| {
                d.text(1, format!("Disk {n}").as_bytes());
                d.text(2, disk.model.as_bytes());
                d.number(3, disk.bytes);
            });
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_windows_is_called_what_it_is() {
        for (product, build, release, name) in [
            ("Windows 10 Pro", 26_100, "24H2", "Windows 11 Pro 24H2"),
            ("Windows 10 Pro", 19_045, "22H2", "Windows 10 Pro 22H2"),
            (
                "Windows Server 2025 Datacenter",
                26_100,
                "24H2",
                "Windows Server 2025 Datacenter 24H2",
            ),
            ("Windows 10 Home", 10_240, "", "Windows 10 Home"),
            ("", 0, "", ""),
        ] {
            assert_eq!(os(product, build, release), name);
        }
    }

    #[test]
    fn a_host_is_started_once() {
        let at = started(0);
        assert!(at > 0);
        assert_eq!(started(at), at);
        assert_eq!(started(at + SAME / 2), at + SAME / 2);
        assert!((started(at + 2 * SAME) - at).abs() < SAME / 2);
    }
}
