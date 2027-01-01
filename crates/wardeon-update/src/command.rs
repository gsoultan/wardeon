// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What the hub and the agent run as root to change themselves, and where
//! they find what came of it.

use std::fs::{self, File, TryLockError};
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::Host;
use crate::install::{Job, install, undo};
use crate::release::{Keys, arch};
use crate::report::{Outcome, Report};

/// The folder of whoever installs. On Linux everybody may read the reports in
/// it, and nobody but root the packages. On Windows all of it is for
/// administrators, as what it is in.
fn state() -> PathBuf {
    if cfg!(windows) {
        let data = std::env::var_os("ProgramData").unwrap_or_else(|| r"C:\ProgramData".into());
        Path::new(&data).join(r"Wardeon\update")
    } else {
        "/var/lib/wardeon-update".into()
    }
}

/// How long to wait for another update of the same part. One takes seconds,
/// unless it waits for another package manager.
const BUSY: Duration = Duration::from_secs(600);
const TRY_AGAIN: Duration = Duration::from_millis(500);

/// The variable a unit sets where there is a service that installs. It names
/// the folder that service looks in.
pub const FOLDER: &str = "WARDEON_UPDATE_DIR";

/// Where the report about `part`, such as `wardeon-hub`, is.
#[must_use]
pub fn report_of(part: &str) -> PathBuf {
    state().join(format!("{part}.report"))
}

/// Installs the release of `part` that is in `from`, or without one puts
/// back the version before. Gives what to tell whoever ran it.
///
/// # Errors
/// If nothing came of it, or it went wrong. The report says so as well.
pub fn apply(part: &str, from: Option<&Path>) -> io::Result<String> {
    let (state, on) = (state(), Host::of(part)?);
    let job = Job {
        part,
        arch: arch(),
        from: from.unwrap_or(Path::new("")).to_owned(),
        keep: state.join(part),
        keys: Keys::built_in(),
    };
    fs::create_dir_all(&state)?;
    // The service and somebody at the keyboard may both be at it.
    let _alone = alone(&state.join(format!("{part}.lock")), BUSY)?;
    let path = report_of(part);
    let report = if from.is_some() {
        install(&job, &on)
    } else {
        // What cannot be written now is tried once more below.
        undo(&job, &on, |r| drop(r.write(&path)))
    };
    report.write(&path)?;
    said(part, &report, from.is_none())
}

/// Has nobody else hold the file `path` for as long as what this gives is
/// there. Waits up to `wait` for whoever does.
fn alone(path: &Path, wait: Duration) -> io::Result<File> {
    let mut open = File::options();
    open.create(true).truncate(false).write(true);
    // Whoever can open it can hold it.
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut open, 0o600);
    let file = open.open(path)?;
    let until = Instant::now() + wait;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(TryLockError::Error(e)) => return Err(e),
            Err(TryLockError::WouldBlock) if Instant::now() < until => {
                std::thread::sleep(TRY_AGAIN);
            }
            Err(TryLockError::WouldBlock) => {
                return Err(io::Error::other("another update is still under way"));
            }
        }
    }
}

fn said(part: &str, r: &Report, undoing: bool) -> io::Result<String> {
    let v = |v: Option<_>| v.map_or_else(|| "?".to_owned(), |v: crate::Version| v.to_string());
    let (from, to, why) = (v(r.from), v(r.to), &r.why);
    match r.outcome {
        Outcome::Done => Ok(format!("{part} is {to} now, and was {from}")),
        Outcome::Undone if undoing => Ok(format!("{part} is {from} again, and was {to}")),
        Outcome::Undone => Err(io::Error::other(format!(
            "{part} {to} does not work here, so {from} is back: {why}"
        ))),
        Outcome::Refused => Err(io::Error::other(format!("nothing was changed: {why}"))),
        Outcome::Broken => Err(io::Error::other(format!(
            "{part} may not work now; install a package of it by hand: {why}"
        ))),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::testing::Dir;

    #[test]
    fn one_update_waits_for_another_but_not_for_ever() {
        let dir = Dir::new();
        let path = dir.path().join("wardeon-hub.lock");
        let first = alone(&path, Duration::ZERO).unwrap();
        let no = alone(&path, Duration::from_millis(1)).unwrap_err();
        assert!(no.to_string().contains("still under way"), "{no}");
        std::thread::scope(|s| {
            let second = s.spawn(|| alone(&path, Duration::from_secs(60)).is_ok());
            drop(first);
            assert!(second.join().unwrap());
        });
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "anybody could hold up updates");
        }
    }
}
