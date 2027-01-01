// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Locking an account: it ends, as one can that is only for a while. Then
//! neither a password nor a key opens it, and its own password is not
//! touched. Who is signed in is put out.

use std::path::Path;

use super::tools::Tools;

/// The day on which a locked account ended, in days since 1970. The day 0
/// means something else to some programs.
const LONG_AGO: &str = "1";
/// It has no end.
const NEVER: &str = "-";

/// What the line of `name` in `file` has at `at`, counted from 0.
fn field(root: &Path, file: &str, name: &str, at: usize) -> Result<Option<String>, String> {
    let text = std::fs::read(root.join(file)).map_err(|e| format!("cannot read /{file}: {e}"))?;
    let text = String::from_utf8_lossy(&text);
    let line = text.lines().find(|l| l.split(':').next() == Some(name));
    Ok(line.and_then(|l| l.split(':').nth(at)).map(str::to_owned))
}

/// Whether the account `name` may be locked, and when it ends now.
///
/// # Errors
/// If it may not, in words.
pub fn may_lock(root: &Path, name: &str) -> Result<String, String> {
    let none = || format!("this host has no account {name:?} of its own");
    let number = field(root, "etc/passwd", name, 2)?.ok_or_else(none)?;
    if number == "0" {
        return Err(format!("{name} is root, without whom nobody could undo it"));
    }
    // One of no person, which another program of this host runs as.
    if name.starts_with('-') || name == "wardeon-agent" {
        return Err(format!("{name} is never locked"));
    }
    let was = field(root, "etc/shadow", name, 7)?.ok_or_else(none)?;
    Ok(if was.is_empty() { NEVER.into() } else { was })
}

/// Locks the account `name`.
///
/// # Errors
/// If that fails, in words.
pub fn lock(tools: &impl Tools, name: &str) -> Result<(), String> {
    tools.ends(name, LONG_AGO)?;
    tools.sign_out(name);
    Ok(())
}

/// Has the account `name` end when it `was` to, unless it was changed since.
///
/// # Errors
/// If that fails, in words.
pub fn open(root: &Path, tools: &impl Tools, name: &str, was: &str) -> Result<(), String> {
    // It may be gone.
    if field(root, "etc/shadow", name, 7)?.as_deref() != Some(LONG_AGO) {
        return Ok(());
    }
    tools.ends(name, if was == NEVER { "-1" } else { was })
}
