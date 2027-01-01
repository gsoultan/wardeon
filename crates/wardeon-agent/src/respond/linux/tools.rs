// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The programs of the host that do it. There is no other way to the
//! firewall without calls that Rust cannot check.

use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Stdio};

use crate::respond::Kind;

/// Where they are looked for, and nowhere else.
const PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";

/// What does something to a host.
pub trait Tools {
    /// What is missing to do something of `kind`.
    fn lacks(&self, kind: Kind) -> Option<&'static str>;

    /// Has the firewall take up `script`, all of it or nothing.
    ///
    /// # Errors
    /// If it does not, in words.
    fn wall(&self, script: &str) -> Result<(), String>;

    /// Sends the process `pid` a signal.
    ///
    /// # Errors
    /// If it cannot be sent.
    fn signal(&self, pid: u32, signal: &str) -> Result<(), String>;

    /// Has the account `name` end `on` a day since 1970, or never if that is
    /// -1.
    ///
    /// # Errors
    /// If that fails.
    fn ends(&self, name: &str, on: &str) -> Result<(), String>;

    /// Ends what `name` is signed in to, if anything says what that is.
    fn sign_out(&self, name: &str);
}

/// Those of this host. Each is done in well under a second, and systemd ends
/// a helper that takes longer than a minute.
#[derive(Clone, Copy, Debug)]
pub struct System;

/// Runs the program `name` and gives it `input`.
fn run(name: &str, args: &[&str], input: &str) -> Result<(), String> {
    let failed = |e: std::io::Error| format!("cannot run {name}: {e}");
    let mut child = Command::new(name)
        .args(args)
        .env_clear()
        .env("PATH", PATH)
        .env("LC_ALL", "C")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(failed)?;
    if let Some(mut to) = child.stdin.take() {
        // If it does not want to hear it, it says why.
        let _ = to.write_all(input.as_bytes());
    }
    let done = child.wait_with_output().map_err(failed)?;
    if done.status.success() {
        return Ok(());
    }
    let why = String::from_utf8_lossy(&done.stderr);
    let why = why.lines().next().unwrap_or("it does not say why");
    Err(format!("{name} failed: {why}"))
}

fn is_there(name: &str) -> bool {
    PATH.split(':')
        .any(|dir| Path::new(dir).join(name).exists())
}

impl Tools for System {
    fn lacks(&self, kind: Kind) -> Option<&'static str> {
        let (name, what) = match kind {
            Kind::Block | Kind::Isolate => ("nft", "the package nftables"),
            Kind::Stop => ("kill", "the program kill"),
            Kind::Lock => ("chage", "the program chage"),
        };
        (!is_there(name)).then_some(what)
    }

    fn wall(&self, script: &str) -> Result<(), String> {
        run("nft", &["-f", "-"], script)
    }

    fn signal(&self, pid: u32, signal: &str) -> Result<(), String> {
        run("kill", &["-s", signal, &pid.to_string()], "")
    }

    fn ends(&self, name: &str, on: &str) -> Result<(), String> {
        run("chage", &["-E", on, name], "")
    }

    fn sign_out(&self, name: &str) {
        // It fails if nobody is, and on hosts where nobody keeps count.
        let _ = run("loginctl", &["terminate-user", name], "");
    }
}
