// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Installing a release, and going back to the version before. This is what
//! the service does that runs as root.
//!
//! Whoever asked is a program that anybody may have taken over, so nothing
//! but the signature is believed. Everything is copied to a folder only root
//! can change before it is checked, and what is installed is that copy.

use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::ask::{Signed, empty, read};
use crate::release::{Keys, Version};
use crate::report::{Outcome, Report};

/// The version before, as it was installed, and the one that is to take its
/// place.
const BEFORE: &str = if cfg!(windows) {
    "before.exe"
} else {
    "before.deb"
};
const NEW: &str = if cfg!(windows) { "new.exe" } else { "new.deb" };

/// What an update is of, and where its files are.
pub struct Job<'a> {
    /// The package, which is also the service: `wardeon-hub`.
    pub part: &'a str,
    /// The processor it is for; see [`arch`](crate::arch).
    pub arch: &'a str,
    /// The folder of whoever asked.
    pub from: PathBuf,
    /// A folder that only root can read or change.
    pub keep: PathBuf,
    /// Whom releases are believed from.
    pub keys: Keys,
}

/// What an update needs of the system it is on.
pub trait System {
    /// The version of `part` that is installed.
    ///
    /// # Errors
    /// If none is, or it is not one of Wardeon's.
    fn installed(&self, part: &str) -> io::Result<Version>;
    /// The version that is in `package`.
    ///
    /// # Errors
    /// If it cannot be read.
    fn version(&self, package: &Path) -> io::Result<Version>;
    /// Makes a package of `part` as it is now in the file `to`.
    ///
    /// # Errors
    /// If it cannot be made.
    fn pack(&self, part: &str, to: &Path) -> io::Result<()>;
    /// Installs `package` in place of what is there, and starts its service
    /// again if it runs.
    ///
    /// # Errors
    /// If it is not installed.
    fn install(&self, package: &Path) -> io::Result<()>;
    /// Starts the service again.
    ///
    /// # Errors
    /// If it does not start.
    fn restart(&self, service: &str) -> io::Result<()>;
    /// Whether the service runs.
    fn runs(&self, service: &str) -> bool;
    /// Whether the service runs, and goes on to for as long as it takes to
    /// be sure.
    ///
    /// # Errors
    /// If not, with what is known of why.
    fn stays_up(&self, service: &str) -> io::Result<()>;
}

/// Installs the release that waits in the folder of `job`, or puts back what
/// there was if it does not stay up. Every way it can end is in the report.
pub fn install(job: &Job<'_>, on: &impl System) -> Report {
    let from = on.installed(job.part).ok();
    let to = Signed::read(&job.from, &job.keys)
        .ok()
        .map(|s| s.release.version);
    let (outcome, why) = match take(job, on) {
        Err(why) => (Outcome::Refused, why),
        Ok(new) => replace(job, on, &new),
    };
    report(outcome, from, to, why)
}

/// Puts back the version that the last update replaced.
///
/// `say` gets the report before anything is done, and again if it turns out
/// otherwise. The old version runs before this is sure of it, and must find
/// by then that somebody wants it: it would ask for the new one again.
pub fn undo(job: &Job<'_>, on: &impl System, say: impl Fn(&Report)) -> Report {
    let was = on.installed(job.part).ok();
    let before = job.keep.join(BEFORE);
    let from = on.version(&before).ok();
    if !before.is_file() {
        let why = "there is no version to go back to: only one update is kept";
        return report(Outcome::Refused, was, None, why.to_owned());
    }
    let done = report(
        Outcome::Undone,
        from,
        was,
        "it was put back by hand".to_owned(),
    );
    say(&done);
    match put_back(job, on, on.runs(job.part)) {
        Ok(()) => done,
        Err(e) => report(Outcome::Broken, from, was, e.to_string()),
    }
}

fn report(outcome: Outcome, from: Option<Version>, to: Option<Version>, why: String) -> Report {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    Report {
        outcome,
        from,
        to,
        at: now.map_or(0, |d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX)),
        why,
    }
}

/// Copies the package out of the folder of whoever asked, and gives the copy
/// if it is one to install.
fn take(job: &Job<'_>, on: &impl System) -> Result<PathBuf, String> {
    let signed = Signed::read(&job.from, &job.keys)?;
    let release = &signed.release;
    let installed = on.installed(job.part);
    release.follows(installed.map_err(|e| format!("cannot tell what is installed: {e}"))?)?;
    let file = release
        .package(job.part, job.arch)
        .ok_or_else(|| format!("it has no {} for {}", job.part, job.arch))?;
    let bytes = read(&job.from.join(&file.name), file.size)
        .map_err(|e| format!("cannot read {}: {e}", file.name))?;
    if !file.is(&bytes) {
        return Err(format!("{} is not what was signed", file.name));
    }
    let new = job.keep.join(NEW);
    empty(&job.keep)
        .and_then(|()| std::fs::write(&new, bytes))
        .map_err(|e| format!("{}: {e}", job.keep.display()))?;
    Ok(new)
}

/// Installs `new`, and undoes it if it does not work.
fn replace(job: &Job<'_>, on: &impl System, new: &Path) -> (Outcome, String) {
    if let Err(e) = on.pack(job.part, &job.keep.join(BEFORE)) {
        let why = format!("cannot keep the version there is, to go back to: {e}");
        return (Outcome::Refused, why);
    }
    // One that somebody stopped stays so.
    let ran = on.runs(job.part);
    let works = on
        .install(new)
        .and_then(|()| if ran { on.stays_up(job.part) } else { Ok(()) });
    let _ = std::fs::remove_file(new);
    let Err(why) = works else {
        return (Outcome::Done, String::new());
    };
    match put_back(job, on, ran) {
        Ok(()) => (Outcome::Undone, why.to_string()),
        Err(e) => {
            let why = format!("{why}; and the version before cannot be put back: {e}");
            (Outcome::Broken, why)
        }
    }
}

fn put_back(job: &Job<'_>, on: &impl System, ran: bool) -> io::Result<()> {
    on.install(&job.keep.join(BEFORE))?;
    if ran {
        // Installing does not start one that had failed.
        on.restart(job.part)?;
        on.stays_up(job.part)?;
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::cell::RefCell;

    use super::*;
    use crate::ask::ask;
    use crate::release::ENDING;
    use crate::testing::{Dir, Signer, release};

    /// A host where a package is a file that says its version, and whether
    /// it works.
    struct Host {
        /// What is installed.
        has: RefCell<String>,
        runs: RefCell<bool>,
        /// What it was asked to do.
        log: RefCell<Vec<String>>,
        /// It cannot do this.
        fails: &'static str,
    }

    impl Host {
        fn new(has: &str) -> Host {
            Host {
                has: RefCell::new(has.into()),
                runs: RefCell::new(true),
                log: RefCell::default(),
                fails: "",
            }
        }

        fn does(&self, what: &str) -> io::Result<()> {
            self.log.borrow_mut().push(what.into());
            if what.starts_with(self.fails) && !self.fails.is_empty() {
                return Err(io::Error::other(format!("{what} failed")));
            }
            Ok(())
        }

        fn log(&self) -> String {
            self.log.borrow().join(", ")
        }
    }

    impl System for Host {
        fn installed(&self, _: &str) -> io::Result<Version> {
            let has = self.has.borrow();
            let v = has.split(' ').next().and_then(Version::parse);
            v.ok_or_else(|| io::Error::other("not installed"))
        }
        fn version(&self, package: &Path) -> io::Result<Version> {
            let text = std::fs::read_to_string(package)?;
            let v = text.split(' ').next().and_then(Version::parse);
            v.ok_or_else(|| io::Error::other("no version"))
        }
        fn pack(&self, _: &str, to: &Path) -> io::Result<()> {
            self.does("pack")?;
            std::fs::write(to, self.has.borrow().as_bytes())
        }
        fn install(&self, package: &Path) -> io::Result<()> {
            let text = std::fs::read_to_string(package).unwrap();
            self.does(&format!("install {text}"))?;
            let works = !text.contains("broken");
            self.runs.replace_with(|r| *r && works);
            self.has.replace(text);
            Ok(())
        }
        fn restart(&self, _: &str) -> io::Result<()> {
            self.runs.replace(true);
            self.does("restart")
        }
        fn runs(&self, _: &str) -> bool {
            *self.runs.borrow()
        }
        fn stays_up(&self, _: &str) -> io::Result<()> {
            let up = *self.runs.borrow();
            up.then_some(()).ok_or_else(|| io::Error::other("it ended"))
        }
    }

    /// Somebody asks for `version`, whose package says `what`.
    fn asked(dir: &Dir, version: &str, what: &str, by: &Signer) -> Job<'static> {
        let job = Job {
            part: "wardeon-hub",
            arch: "amd64",
            from: dir.path().join("from"),
            keep: dir.path().join("keep"),
            keys: Signer::new(1).keys(),
        };
        empty(&job.from).unwrap();
        let r = release(version, &[("wardeon-hub", "amd64", what.as_bytes())]);
        let text = r.to_string();
        let signed = Signed {
            signature: by.sign(&text).into_bytes(),
            text: text.into_bytes(),
            release: r.clone(),
        };
        signed.write(&job.from).unwrap();
        let file = r.package("wardeon-hub", "amd64").unwrap();
        std::fs::write(job.from.join(&file.name), what).unwrap();
        ask(&job.from).unwrap();
        job
    }

    fn v(text: &str) -> Option<Version> {
        Version::parse(text)
    }

    #[test]
    fn a_release_replaces_what_is_there_and_can_be_undone_later() {
        let dir = Dir::new();
        let on = Host::new("1.0.0");
        let job = asked(&dir, "1.1.0", "1.1.0 good", &Signer::new(1));
        let r = install(&job, &on);
        assert_eq!(
            (r.outcome, r.from, r.to),
            (Outcome::Done, v("1.0.0"), v("1.1.0"))
        );
        assert!(r.why.is_empty() && r.at > 0, "{r}");
        assert_eq!(on.log(), "pack, install 1.1.0 good");

        // It is what is there now that a second one would go back from.
        let again = install(&job, &on);
        assert_eq!(again.outcome, Outcome::Refused);
        assert!(again.why.contains("not later"), "{again}");
        // The version that comes back finds that it was wanted.
        let said = RefCell::new(None);
        let r = undo(&job, &on, |r| {
            assert_eq!(*on.has.borrow(), "1.1.0 good");
            said.replace(Some(r.clone()));
        });
        assert_eq!(
            (r.outcome, r.from, r.to),
            (Outcome::Undone, v("1.0.0"), v("1.1.0"))
        );
        assert_eq!(said.take(), Some(r));
        assert_eq!(*on.has.borrow(), "1.0.0");
    }

    #[test]
    fn one_that_cannot_be_put_back_by_hand_says_so_after_all() {
        let dir = Dir::new();
        let job = asked(&dir, "1.1.0", "1.1.0 good", &Signer::new(1));
        let on = Host::new("1.0.0");
        install(&job, &on);
        let on = Host {
            fails: "install",
            ..Host::new("1.1.0")
        };
        let said = RefCell::new(None);
        let r = undo(&job, &on, |r| {
            said.replace(Some((r.outcome, r.at)));
        });
        assert_eq!((r.outcome, r.from), (Outcome::Broken, v("1.0.0")));
        let (outcome, at) = said.take().unwrap();
        assert!(outcome == Outcome::Undone && at < r.at, "{r}");
    }

    #[test]
    fn one_that_does_not_stay_up_is_undone() {
        let dir = Dir::new();
        let on = Host::new("1.0.0");
        let r = install(&asked(&dir, "1.1.0", "1.1.0 broken", &Signer::new(1)), &on);
        assert_eq!((r.outcome, r.why.as_str()), (Outcome::Undone, "it ended"));
        assert_eq!((r.from, r.to), (v("1.0.0"), v("1.1.0")));
        assert_eq!(
            on.log(),
            "pack, install 1.1.0 broken, install 1.0.0, restart"
        );
        assert!(on.runs("") && *on.has.borrow() == "1.0.0");
    }

    #[test]
    fn one_that_cannot_be_installed_or_undone_says_so() {
        let dir = Dir::new();
        let job = asked(&dir, "1.1.0", "1.1.0 good", &Signer::new(1));
        let on = Host {
            fails: "install 1.1.0",
            ..Host::new("1.0.0")
        };
        let r = install(&job, &on);
        assert_eq!(r.outcome, Outcome::Undone);
        assert!(r.why.contains("install 1.1.0 good failed"), "{r}");

        let on = Host {
            fails: "install",
            ..Host::new("1.0.0")
        };
        let r = install(&job, &on);
        assert_eq!(r.outcome, Outcome::Broken);
        assert!(r.why.contains("cannot be put back"), "{r}");

        // With nothing to go back to, nothing is begun.
        let on = Host {
            fails: "pack",
            ..Host::new("1.0.0")
        };
        let r = install(&job, &on);
        assert_eq!((r.outcome, on.log().as_str()), (Outcome::Refused, "pack"));
        let r = undo(
            &Job {
                keep: dir.path().join("none"),
                ..job
            },
            &on,
            |r| assert_eq!(r.why, "", "nothing is begun"),
        );
        assert_eq!((r.outcome, r.from), (Outcome::Refused, v("1.0.0")));
    }

    #[test]
    fn one_that_was_stopped_stays_so() {
        let dir = Dir::new();
        let on = Host::new("1.0.0");
        on.runs.replace(false);
        let r = install(&asked(&dir, "1.1.0", "1.1.0 good", &Signer::new(1)), &on);
        assert_eq!(r.outcome, Outcome::Done);
        assert!(!on.runs(""));
        assert!(!on.log().contains("restart"));
    }

    /// A hub or an agent that was taken over asks for whatever it likes.
    #[test]
    fn nothing_is_installed_that_was_not_signed_or_is_not_later() {
        let dir = Dir::new();
        let ours = Signer::new(1);
        let package = &format!("wardeon-hub_1.1.0_amd64{ENDING}");
        let refused = |job: &Job<'_>, has: &str| {
            let on = Host::new(has);
            let r = install(job, &on);
            assert_eq!(
                (r.outcome, on.log().as_str()),
                (Outcome::Refused, ""),
                "{r}"
            );
            r.why
        };
        let job = asked(&dir, "1.1.0", "1.1.0 evil", &Signer::new(2));
        assert!(refused(&job, "1.0.0").contains("not signed"));
        let job = asked(&dir, "1.1.0", "1.1.0 good", &ours);
        assert!(refused(&job, "1.1.0").contains("not later"));
        assert!(refused(&job, "2.0.0").contains("not later"));
        assert!(refused(&job, "").contains("what is installed"));
        assert!(
            refused(
                &Job {
                    arch: "arm64",
                    ..job
                },
                "1.0.0"
            )
            .contains("for arm64")
        );

        let job = asked(&dir, "1.1.0", "1.1.0 good", &ours);
        std::fs::write(job.from.join(package), "1.1.0 evil").unwrap();
        assert!(refused(&job, "1.0.0").contains("not what was signed"));
        std::fs::write(job.from.join(package), "1.1.0 good and more").unwrap();
        assert!(refused(&job, "1.0.0").contains("larger"));
        std::fs::remove_file(job.from.join(package)).unwrap();
        assert!(refused(&job, "1.0.0").contains("cannot read"));
    }
}
