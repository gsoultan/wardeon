// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Windows: the package is the program itself, which runs as a service
//! (ADR 0014).
//!
//! The installer puts the agent on a host the first time. From then on only
//! its one file changes, and the one before is kept: that takes a second, can
//! be undone without the installer of the version before, and waits for no
//! other program that installs something.

use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use wardeon_windows::control::{Service, State};
use wardeon_windows::registry;

use crate::install::System;
use crate::release::Version;

/// How long a service must run before it is believed to work, and how often
/// it is looked at meanwhile.
const STAYS_UP: Duration = Duration::from_secs(10);
const LOOK: Duration = Duration::from_millis(500);
/// How long it may take to start, and to stop.
const PATIENCE: Duration = Duration::from_secs(30);
/// How long to wait for a program that holds a file. An antivirus reads each
/// new one, and nobody can move it meanwhile.
const HELD: Duration = Duration::from_secs(30);
const TRY_AGAIN: Duration = Duration::from_millis(200);

/// Where the installer says under which name Windows lists it, and where
/// Windows keeps that list.
const OURS: &str = r"HKLM\SOFTWARE\Wardeon\Agent";
const LIST: &str = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";

/// The most programs that are moved aside and not deleted yet. One that runs
/// cannot be, so it is later.
const ASIDE: u32 = 8;

/// A service and its program.
pub struct Exe {
    service: Service,
    program: PathBuf,
}

impl Exe {
    /// Those of `part`, which is what the service is called.
    ///
    /// # Errors
    /// If there is no such service, or whoever asks is no administrator.
    pub fn of(part: &str) -> io::Result<Exe> {
        let service = Service::open(part)?
            .ok_or_else(|| io::Error::other(format!("there is no service {part} on this host")))?;
        Ok(Exe {
            program: service.program()?,
            service,
        })
    }
}

impl System for Exe {
    fn installed(&self, _: &str) -> io::Result<Version> {
        version(&self.program)
    }

    fn version(&self, package: &Path) -> io::Result<Version> {
        version(package)
    }

    fn pack(&self, _: &str, to: &Path) -> io::Result<()> {
        fs::copy(&self.program, to).map(|_| ())
    }

    fn install(&self, package: &Path) -> io::Result<()> {
        // The one that runs goes on until the new one is in its place.
        replace(&self.program, package)?;
        if let Ok(new) = version(&self.program) {
            list(new);
        }
        if self.service.state()? == State::Stopped {
            return Ok(());
        }
        self.service.stop(PATIENCE)?;
        self.service.start(PATIENCE)
    }

    fn restart(&self, _: &str) -> io::Result<()> {
        self.service.stop(PATIENCE)?;
        self.service.start(PATIENCE)
    }

    fn runs(&self, _: &str) -> bool {
        self.service.state().is_ok_and(|s| s != State::Stopped)
    }

    fn stays_up(&self, part: &str) -> io::Result<()> {
        let first = self.service.state()?;
        let until = Instant::now() + STAYS_UP;
        while Instant::now() < until {
            // One that ends and is started again has another number.
            let now = self.service.state()?;
            if now != first || !matches!(now, State::Running(_)) {
                return Err(io::Error::other(format!(
                    "{part} did not stay up; see agent.log in the folder of its settings"
                )));
            }
            std::thread::sleep(LOOK);
        }
        Ok(())
    }
}

/// What `program` says it is: `wardeon-agent 1.2.3`.
fn version(program: &Path) -> io::Result<Version> {
    let named = |e: io::Error| io::Error::new(e.kind(), format!("{}: {e}", program.display()));
    let said = Command::new(program)
        .arg("--version")
        .stdin(Stdio::null())
        .output()
        .map_err(named)?;
    let said = String::from_utf8_lossy(&said.stdout);
    let last = said.trim().rsplit(' ').next().and_then(Version::parse);
    last.ok_or_else(|| {
        let what = program.display();
        io::Error::other(format!(
            "{what} says {said:?}, which is no version of Wardeon's"
        ))
    })
}

/// The path of a file beside `program` whose name is that one's and `more`.
fn beside(program: &Path, more: &str) -> PathBuf {
    let mut name = OsString::from(program);
    name.push(more);
    name.into()
}

/// The places for the programs that are moved aside.
fn aside(program: &Path) -> impl Iterator<Item = PathBuf> + '_ {
    (0..ASIDE).map(move |n| beside(program, &format!(".{n}.old")))
}

/// Deletes the programs that an update moved aside and that no longer run.
/// Says whether none is left.
pub fn tidy(program: &Path) -> bool {
    let left = aside(program).filter(
        |old| matches!(fs::remove_file(old), Err(e) if e.kind() != io::ErrorKind::NotFound),
    );
    left.count() == 0
}

/// Puts a copy of `new` in the place of `program`, which may be running.
fn replace(program: &Path, new: &Path) -> io::Result<()> {
    tidy(program);
    let copy = beside(program, ".new");
    fs::copy(new, &copy)?;
    // It has to be there whole, should the power fail after this.
    fs::File::options().write(true).open(&copy)?.sync_all()?;
    let old = aside(program).find(|p| fs::symlink_metadata(p).is_err());
    let old = old.ok_or_else(|| io::Error::other("the programs before are still running"))?;
    rename(program, &old)?;
    if let Err(e) = rename(&copy, program) {
        rename(&old, program)?;
        return Err(e);
    }
    Ok(())
}

/// Renames a file once nobody holds it any more.
fn rename(from: &Path, to: &Path) -> io::Result<()> {
    let until = Instant::now() + HELD;
    loop {
        match fs::rename(from, to) {
            Err(e) if e.kind() != io::ErrorKind::NotFound && Instant::now() < until => {
                std::thread::sleep(TRY_AGAIN);
            }
            Err(e) => {
                let what = format!("cannot rename {} to {}", from.display(), to.display());
                return Err(io::Error::new(e.kind(), format!("{what}: {e}")));
            }
            Ok(()) => return Ok(()),
        }
    }
}

/// Has Windows list the version that is there now among the programs that are
/// installed. Nothing depends on it but what people and inventories see.
fn list(version: Version) {
    if let Ok(product) = registry::text(OURS, "Product") {
        let at = format!(r"{LIST}\{product}");
        let _ = registry::set_text(&at, "DisplayVersion", &version.to_string());
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::testing::Dir;

    #[test]
    fn a_program_is_replaced_while_it_runs() {
        let dir = Dir::new();
        let at = |name: &str| dir.path().join(name);
        let (program, new) = (at("wardeon-agent.exe"), at("new.exe"));
        // Any program that waits.
        let system = PathBuf::from(std::env::var("SystemRoot").unwrap()).join("System32");
        fs::copy(system.join("cmd.exe"), &program).unwrap();
        let mut runs = Command::new(&program)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        for what in ["one", "two"] {
            fs::write(&new, what).unwrap();
            replace(&program, &new).unwrap();
            assert_eq!(fs::read_to_string(&program).unwrap(), what);
        }
        assert!(!tidy(&program), "it runs, so it cannot be deleted");
        drop(runs.stdin.take());
        runs.wait().unwrap();
        // It may be held for a moment after it ended.
        let gone = (0..100).any(|_| {
            std::thread::sleep(Duration::from_millis(10));
            tidy(&program)
        });
        assert!(gone);
        let mut left: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        left.sort();
        assert_eq!(left, ["new.exe", "wardeon-agent.exe"]);
    }

    #[test]
    fn what_cannot_be_put_there_leaves_the_program_as_it_is() {
        let dir = Dir::new();
        let program = dir.path().join("wardeon-agent.exe");
        fs::write(&program, "one").unwrap();
        assert!(replace(&program, &dir.path().join("none.exe")).is_err());
        assert_eq!(fs::read_to_string(&program).unwrap(), "one");
    }

    #[test]
    fn a_program_that_is_none_of_ours_has_no_version() {
        let dir = Dir::new();
        let program = dir.path().join("x.exe");
        fs::write(&program, "no program").unwrap();
        assert!(version(&program).is_err());
    }
}
