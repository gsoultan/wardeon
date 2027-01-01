// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Ends a process.

use std::io;
use std::time::Duration;

use wardeon_windows::process::{self, Process};

/// How much its start may differ from what the hub was told: an older agent
/// may have cut it to a second.
const ABOUT: u64 = 1_000_000_000;
/// How long a process may take to end.
const ENDS: Duration = Duration::from_secs(3);
/// The numbers up to this are the kernel's.
const KERNEL: u32 = 4;

/// Ends the process `pid` if it is called `name` and began at `started`.
///
/// # Errors
/// If it is another one, may not be ended or does not end, in words.
pub fn stop(pid: u32, started: i64, name: &str) -> Result<(), String> {
    if pid <= KERNEL {
        return Err("it is a part of the kernel".into());
    }
    if pid == std::process::id() {
        return Err("it is the agent, and nobody could say what came of it".into());
    }
    let gone = || format!("the process {pid}, {name}, has ended already");
    // Looked at first: that is allowed of some that nobody may end.
    let looked = Process::open(pid).map_err(|_| gone())?;
    let mut called = None;
    process::all(|p| {
        if p.pid == pid {
            called = Some(p.name);
        }
        called.is_none()
    })
    .map_err(|e| format!("cannot see what runs: {e}"))?;
    let (began, _) = looked
        .times()
        .map_err(|e| format!("cannot look at it: {e}"))?;
    if called.as_deref() != Some(name) || began.abs_diff(started) > ABOUT {
        return Err(gone());
    }
    // Who cannot be asked that is no process anybody started.
    if looked.is_critical().unwrap_or(true) {
        return Err("without this process Windows stops".into());
    }
    // While it was looked at its number stayed its own.
    let failed = |e: io::Error| match e.kind() {
        io::ErrorKind::PermissionDenied => "Windows protects it from everybody".to_owned(),
        _ => format!("it does not end: {e}"),
    };
    let ended = Process::to_end(pid)
        .and_then(|p| p.end(ENDS))
        .map_err(failed)?;
    drop(looked);
    if ended {
        Ok(())
    } else {
        Err("it was told to end and waits for a disk or a device".into())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::process::{Child, Command, Stdio};

    struct Waits(Child);

    impl Drop for Waits {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[test]
    fn only_the_one_that_was_meant_is_ended() {
        let child = Command::new("cmd")
            .args(["/d", "/c", "pause"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let mut child = Waits(child);
        let pid = child.0.id();
        let (began, _) = Process::open(pid).unwrap().times().unwrap();
        for (at, name) in [
            (began, "other.exe"),
            (began - 2_000_000_000, "cmd.exe"),
            (began + 2_000_000_000, "cmd.exe"),
            (0, "cmd.exe"),
        ] {
            assert!(stop(pid, at, name).unwrap_err().contains("ended already"));
        }
        assert!(child.0.try_wait().unwrap().is_none());
        if wardeon_windows::eventlog::is_wine() {
            // Which does not say who is critical.
            return;
        }
        stop(pid, began, "cmd.exe").unwrap();
        assert!(child.0.try_wait().unwrap().is_some());
        let again = stop(pid, began, "cmd.exe").unwrap_err();
        assert!(again.contains("ended already"), "{again}");
    }

    #[test]
    fn nobody_ends_the_agent_or_what_windows_needs() {
        assert!(stop(4, 0, "System").unwrap_err().contains("kernel"));
        let me = std::process::id();
        assert!(stop(me, 0, "x").unwrap_err().contains("agent"));
        if wardeon_windows::eventlog::is_wine() {
            return;
        }
        let mut needed = None;
        process::all(|p| {
            if p.name == "csrss.exe" {
                needed = Some(p.pid);
            }
            needed.is_none()
        })
        .unwrap();
        let pid = needed.unwrap();
        // Who runs the tests may not even look at it, if it is no
        // administrator.
        if let Ok(it) = Process::open(pid) {
            let began = it.times().unwrap().0;
            let why = stop(pid, began, "csrss.exe").unwrap_err();
            assert!(why.contains("Windows stops"), "{why}");
        }
    }
}
