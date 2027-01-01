// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Debian and Ubuntu: packages through `dpkg`, services through `systemctl`.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::ask::empty;
use crate::install::System;
use crate::release::Version;

/// How long a service must run before it is believed to work, and how often
/// it is looked at meanwhile.
const STAYS_UP: Duration = Duration::from_secs(10);
const LOOK: Duration = Duration::from_millis(500);
/// How long to wait for another package manager to finish, as the one that
/// installs security updates by night.
const BUSY: Duration = Duration::from_secs(300);
const TRY_AGAIN: Duration = Duration::from_secs(5);
/// Where `dpkg` is told of files that belong to a package.
const CONTROL: &str = "DEBIAN";

/// A system with `dpkg` and `systemd`.
pub struct Dpkg;

impl Dpkg {
    /// The one this host has, for a part that is installed there.
    ///
    /// # Errors
    /// None: what is missing is found out when it is asked.
    pub fn of(_: &str) -> io::Result<Dpkg> {
        Ok(Dpkg)
    }
}

/// Runs a program and gives what it printed.
fn run(program: &str, args: &[&str]) -> io::Result<String> {
    let done = Command::new(program)
        .args(args)
        .env("LC_ALL", "C")
        .env("DEBIAN_FRONTEND", "noninteractive")
        .stdin(Stdio::null())
        .output()
        .map_err(|e| io::Error::new(e.kind(), format!("{program}: {e}")))?;
    if done.status.success() {
        return Ok(String::from_utf8_lossy(&done.stdout).into_owned());
    }
    let said = String::from_utf8_lossy(&done.stderr);
    let first = args.first().unwrap_or(&"");
    Err(io::Error::other(format!(
        "{program} {first} failed: {}",
        said.trim()
    )))
}

fn path(p: &Path) -> io::Result<&str> {
    p.to_str()
        .ok_or_else(|| io::Error::other(format!("{} is not text", p.display())))
}

/// Whether `dpkg` said that somebody else is using it.
fn is_busy(e: &io::Error) -> bool {
    let said = e.to_string();
    said.contains("lock was locked") || said.contains("is locked by another process")
}

impl System for Dpkg {
    fn installed(&self, part: &str) -> io::Result<Version> {
        let said = run("dpkg-query", &["-W", "-f=${Version}", part])?;
        Version::parse(&said).ok_or_else(|| {
            io::Error::other(format!("{part} {said:?} is not a version of Wardeon's"))
        })
    }

    fn version(&self, package: &Path) -> io::Result<Version> {
        let said = run("dpkg-deb", &["-f", path(package)?, "Version"])?;
        Version::parse(said.trim())
            .ok_or_else(|| io::Error::other(format!("{said:?} is not a version of Wardeon's")))
    }

    fn pack(&self, part: &str, to: &Path) -> io::Result<()> {
        let root = to.with_extension("pack");
        let packed = pack(part, &root).and_then(|()| {
            // Quick rather than small: it is deleted by the next update.
            let args = ["-Zgzip", "-z1", "--root-owner-group", "--build"];
            run(
                "dpkg-deb",
                &[&args[..], &[path(&root)?, path(to)?]].concat(),
            )
        });
        let _ = fs::remove_dir_all(&root);
        packed.map(|_| ())
    }

    fn install(&self, package: &Path) -> io::Result<()> {
        let args = [
            // The settings stay as they are.
            "--force-confold",
            "--force-confdef",
            "--force-downgrade",
            "--install",
            path(package)?,
        ];
        let until = Instant::now() + BUSY;
        loop {
            match run("dpkg", &args) {
                Err(e) if is_busy(&e) && Instant::now() < until => std::thread::sleep(TRY_AGAIN),
                done => return done.map(|_| ()),
            }
        }
    }

    fn restart(&self, service: &str) -> io::Result<()> {
        run("systemctl", &["restart", service]).map(|_| ())
    }

    fn runs(&self, service: &str) -> bool {
        run("systemctl", &["is-active", "--quiet", service]).is_ok()
    }

    fn stays_up(&self, service: &str) -> io::Result<()> {
        let process = || run("systemctl", &["show", "-p", "MainPID", "--value", service]);
        let first = process()?;
        let until = Instant::now() + STAYS_UP;
        while Instant::now() < until {
            // One that ends and is started again has another number.
            if !self.runs(service) || process()? != first {
                let why = format!("{service} did not stay up; see journalctl -u {service}");
                return Err(io::Error::other(why));
            }
            std::thread::sleep(LOOK);
        }
        Ok(())
    }
}

/// Lays out in `root` what `dpkg-deb` makes a package of `part` from, with
/// each file as it is now.
fn pack(part: &str, root: &Path) -> io::Result<()> {
    empty(root)?;
    let control = root.join(CONTROL);
    fs::create_dir(&control)?;
    readable(&control)?;
    readable(root)?;
    let status = run("dpkg-query", &["-s", part])?;
    fs::write(control.join("control"), control_of(&status))?;
    for script in run("dpkg-query", &["--control-path", part])?.lines() {
        let from = Path::new(script);
        // /var/lib/dpkg/info/wardeon-hub.postinst
        if let Some(name) = from.extension().filter(|n| *n != "list") {
            fs::copy(from, control.join(name))?;
        }
    }
    for file in run("dpkg-query", &["-L", part])?.lines() {
        let to = root.join(file.trim_start_matches('/'));
        copy(Path::new(file), &to)?;
    }
    Ok(())
}

/// What the package said of itself: `status` without what `dpkg` added.
fn control_of(status: &str) -> String {
    let mut ours = true;
    let mut text = String::new();
    for line in status.lines() {
        if !line.starts_with(' ') {
            let field = line.split(':').next().unwrap_or_default();
            ours = !["Status", "Conffiles", "Config-Version"].contains(&field);
        }
        if ours && !line.is_empty() {
            text.push_str(line);
            text.push('\n');
        }
    }
    text
}

fn copy(from: &Path, to: &Path) -> io::Result<()> {
    let what = match fs::symlink_metadata(from) {
        // Settings that somebody deleted.
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        what => what?,
    };
    if what.is_dir() {
        fs::create_dir_all(to)?;
        return fs::set_permissions(to, what.permissions());
    }
    if what.is_symlink() {
        return link(&fs::read_link(from)?, to);
    }
    fs::copy(from, to).map(|_| ())
}

fn link(target: &PathBuf, to: &Path) -> io::Result<()> {
    std::os::unix::fs::symlink(target, to)
}

/// `dpkg-deb` wants the folder of a package to be open to all.
fn readable(dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o755))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn a_package_is_described_as_it_described_itself() {
        let status = "Package: wardeon-hub\nStatus: install ok installed\nVersion: 1.2.3\n\
                      Conffiles:\n /etc/wardeon/hub.env 0123\nDepends: libc6 (>= 2.35)\n\
                      Description: Wardeon hub\n Takes events.\n .\n And more.\n";
        assert_eq!(
            control_of(status),
            "Package: wardeon-hub\nVersion: 1.2.3\nDepends: libc6 (>= 2.35)\n\
             Description: Wardeon hub\n Takes events.\n .\n And more.\n"
        );
    }

    #[test]
    fn another_package_manager_is_waited_for_and_nothing_else() {
        let said = |s: &str| is_busy(&io::Error::other(s.to_owned()));
        assert!(said(
            "dpkg: error: dpkg frontend lock was locked by another process with pid 7"
        ));
        assert!(said(
            "dpkg: error: dpkg database is locked by another process"
        ));
        assert!(!said("dpkg: error processing archive x.deb (--install)"));
    }

    #[test]
    fn what_a_program_says_when_it_fails_is_passed_on() {
        assert!(run("true", &[]).is_ok());
        let e = run("ls", &["/there/is/no/such/file"]).unwrap_err();
        assert!(e.to_string().contains("No such file"), "{e}");
        assert!(run("there-is-no-such-program", &[]).is_err());
    }
}
