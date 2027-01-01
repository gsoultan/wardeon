// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What runs on this host.

use std::io;

use wardeon_windows::process::{self, Process};

use super::PROCESSES;
use super::body::Body;
use super::command;
use super::names::Names;

const MAX_PROCESSES: usize = 2_000;

/// Windows' own kernel, which has a number as a program has one.
pub const KERNEL: u32 = 4;
/// Whose it is.
pub const KERNELS: &str = "SYSTEM";

/// What an option begins with.
const SIGNS: &[u8] = b"-/";

/// The words of a command: what is between spaces, unless those are in quotes.
fn words(command: &str) -> impl Iterator<Item = &[u8]> {
    let mut quoted = false;
    command
        .as_bytes()
        .split(move |b| {
            quoted ^= *b == b'"';
            !quoted && matches!(b, b' ' | b'\t')
        })
        .filter(|w| !w.is_empty())
}

/// The name of the service in `svchost.exe -k netsvcs -p -s Schedule`: most
/// services are in programs of that name.
pub fn service(command: &str) -> Option<&str> {
    let mut words = words(command);
    words.find(|w| *w == b"-s")?;
    std::str::from_utf8(words.next()?).ok()
}

/// Writes them.
///
/// # Errors
/// If they cannot be listed.
pub fn write(names: &mut Names, to: &mut Body) -> io::Result<()> {
    let (mut room, mut line) = (Vec::new(), Vec::new());
    let mut all = Vec::new();
    process::all(|p| {
        all.push(p);
        all.len() < 2 * MAX_PROCESSES
    })?;
    for p in all {
        // Some are for nobody to look at, and some are gone by now.
        let it = Process::open(p.pid).ok();
        let user = match it.as_ref().and_then(|i| i.owner().ok()) {
            Some(sid) => names.of(&sid),
            None if p.pid == KERNEL => KERNELS.to_owned(),
            None => String::new(),
        };
        let started = it.as_ref().and_then(|i| i.times().ok()).map_or(0, |t| t.0);
        line.clear();
        if let Some(Ok(text)) = it.as_ref().map(|i| i.command(&mut room)) {
            command::line(words(&text), SIGNS, &mut line);
        }
        to.item(PROCESSES, MAX_PROCESSES, |to| {
            to.number(1, p.pid.into());
            to.number(2, p.parent.into());
            to.text(3, p.name.as_bytes());
            to.text(4, user.as_bytes());
            to.text(5, &line);
            to.number(6, u64::try_from(started).unwrap_or(0));
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_command_is_told_without_the_passwords_in_it() {
        let told = |command: &str| {
            let mut line = Vec::new();
            command::line(words(command), SIGNS, &mut line);
            String::from_utf8_lossy(&line).into_owned()
        };
        for (command, line) in [
            (
                r#""C:\Program Files\x\x.exe"  --name "a b""#,
                r#""C:\Program Files\x\x.exe" --name "a b""#,
            ),
            (
                r#"app.exe /password:"two words" /v"#,
                "app.exe /password:*** /v",
            ),
            (
                r#"app.exe -Password "two words" -v"#,
                "app.exe -Password *** -v",
            ),
            ("app.exe /password /v", "app.exe /password /v"),
            (
                "cmdkey /user:ann /pass:geheim",
                "cmdkey /user:ann /pass:***",
            ),
            (
                r"C:\x.exe https://ann:geheim@host/",
                r"C:\x.exe https://ann:***@host/",
            ),
            (r#"x "no end --password=a"#, r#"x "no end --password=***"#),
            (
                r#"x "in it --password=a" b"#,
                r#"x "in it --password=*** b"#,
            ),
        ] {
            assert_eq!(told(command), line);
        }
    }

    #[test]
    fn a_service_is_known_by_what_it_was_started_with() {
        let of = r"C:\WINDOWS\system32\svchost.exe -k netsvcs -p -s Schedule";
        assert_eq!(service(of), Some("Schedule"));
        assert_eq!(service("svchost.exe -k RPCSS -p"), None);
        assert_eq!(service("svchost.exe -k x -s"), None);
    }
}
