// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Which paths are checked.

use std::ffi::OsStr;
use std::path::{Component, Path, PathBuf};

use super::own::same;
use crate::os;

/// Where a path is, as seen from what is to be checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place {
    /// It has nothing to do with it.
    Outside,
    /// Something that is checked is below it, or would be.
    OnTheWay,
    /// It is checked.
    Inside,
}

/// The paths to check, with all that is below them, and those to leave out.
/// A part of a path that is `*` is any one name: `/home/*/.ssh`.
#[derive(Clone, Debug, Default)]
pub struct Scope {
    /// What is checked, with all that is below it.
    pub paths: Vec<PathBuf>,
    /// What is not, with all that is below it.
    pub skip: Vec<PathBuf>,
}

impl Scope {
    /// The same, each path by the names its parts have: a folder is listed
    /// with those, and never with the short ones (`PROGRA~1`) of Windows.
    #[must_use]
    pub fn by_real_names(self) -> Scope {
        let real = |paths: Vec<PathBuf>| paths.iter().map(|p| os::whole(p)).collect();
        Scope {
            paths: real(self.paths),
            skip: real(self.skip),
        }
    }

    /// Where `path` is.
    #[must_use]
    pub fn place(&self, path: &Path) -> Place {
        if covered(&self.skip, path) {
            return Place::Outside;
        }
        let mut best = Place::Outside;
        for p in &self.paths {
            match fits(p, path) {
                Place::Inside => return Place::Inside,
                Place::OnTheWay => best = Place::OnTheWay,
                Place::Outside => {}
            }
        }
        best
    }

    /// The names in `dir`, a folder on the way, that lead further. `None` if
    /// any might.
    #[must_use]
    pub fn next(&self, dir: &Path) -> Option<Vec<&OsStr>> {
        let depth = dir.components().count();
        let mut names: Vec<&OsStr> = Vec::new();
        for p in &self.paths {
            if fits(p, dir) != Place::OnTheWay {
                continue;
            }
            match p.components().nth(depth) {
                None => return None,
                Some(c) if is_any(c) => return None,
                Some(c) if !names.iter().any(|n| same(Component::Normal(n), c)) => {
                    names.push(c.as_os_str());
                }
                Some(_) => {}
            }
        }
        Some(names)
    }

    /// Whether `path` is one user's among many: it matters only for patterns
    /// whose `*` stands for a part of it. `/home/*/.ssh` makes `/home/eve`
    /// Eve's, and leaves `/home` the host's.
    #[must_use]
    pub fn is_a_users(&self, path: &Path) -> bool {
        let depth = path.components().count();
        let mut any = false;
        for p in self
            .paths
            .iter()
            .filter(|p| fits(p, path) != Place::Outside)
        {
            if !p.components().take(depth).any(is_any) {
                return false;
            }
            any = true;
        }
        any
    }

    /// The part of `path` that a pattern with a `*` in it fits, if `path` is
    /// checked for that reason only. It belongs to one of many users, any of
    /// whom may be hostile.
    #[must_use]
    pub fn of_a_user<'a>(&self, path: &'a Path) -> Option<&'a Path> {
        let mut found = None;
        for p in self.paths.iter().filter(|p| fits(p, path) == Place::Inside) {
            if !p.components().any(is_any) {
                return None;
            }
            let below = path.components().count() - p.components().count();
            found = path.ancestors().nth(below);
        }
        found
    }
}

/// Whether a part of a pattern is any one name.
fn is_any(part: Component<'_>) -> bool {
    part == Component::Normal("*".as_ref())
}

/// Whether `path` is one of `patterns` or below one.
#[must_use]
pub fn covered(patterns: &[PathBuf], path: &Path) -> bool {
    patterns.iter().any(|p| fits(p, path) == Place::Inside)
}

fn fits(pattern: &Path, path: &Path) -> Place {
    let mut path = path.components();
    for want in pattern.components() {
        match path.next() {
            None => return Place::OnTheWay,
            Some(is) if same(is, want) || is_any(want) => {}
            Some(_) => return Place::Outside,
        }
    }
    Place::Inside
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_path_is_inside_on_the_way_or_neither() {
        let s = Scope {
            paths: ["/etc", "/home/*/.ssh", "/var/spool/cron"]
                .map(PathBuf::from)
                .to_vec(),
            skip: vec!["/etc/adjtime".into(), "/etc/cups/certs".into()],
        };
        for (path, place) in [
            ("/", Place::OnTheWay),
            ("/etc", Place::Inside),
            ("/etc/ssh/sshd_config", Place::Inside),
            ("/etc2", Place::Outside),
            ("/etc/adjtime", Place::Outside),
            ("/etc/adjtime2", Place::Inside),
            ("/etc/cups/certs/a.pem", Place::Outside),
            ("/home", Place::OnTheWay),
            ("/home/eve", Place::OnTheWay),
            ("/home/eve/.ssh", Place::Inside),
            ("/home/eve/.ssh/authorized_keys", Place::Inside),
            ("/home/eve/photos", Place::Outside),
            ("/home/eve/x/.ssh", Place::Outside),
            ("/var/spool", Place::OnTheWay),
            ("/var/log", Place::Outside),
        ] {
            assert_eq!(s.place(Path::new(path)), place, "{path}");
        }
        assert_eq!(Scope::default().place(Path::new("/")), Place::Outside);
        let next = |p| s.next(Path::new(p));
        fn names<'a>(n: &[&'a str]) -> Option<Vec<&'a OsStr>> {
            Some(n.iter().map(|n| OsStr::new(*n)).collect())
        }
        assert_eq!(next("/"), names(&["etc", "home", "var"]));
        assert_eq!(next("/home"), None);
        assert_eq!(next("/home/eve"), names(&[".ssh"]));
    }

    #[test]
    fn what_belongs_to_a_user_is_told_from_what_does_not() {
        let s = Scope {
            paths: ["/etc", "/home/*/.ssh", "/home/bob"]
                .map(PathBuf::from)
                .to_vec(),
            skip: Vec::new(),
        };
        for (path, root) in [
            ("/etc/passwd", None),
            ("/home/eve/.ssh/a/b", Some("/home/eve/.ssh")),
            ("/home/eve/.ssh", Some("/home/eve/.ssh")),
            // Asked for by name as well.
            ("/home/bob/.ssh/a", None),
            ("/home/eve", None),
        ] {
            assert_eq!(s.of_a_user(Path::new(path)), root.map(Path::new), "{path}");
        }
        for (path, theirs) in [
            ("/home/eve", true),
            ("/home/eve/.ssh/a", true),
            ("/home", false),
            ("/home/bob", false),
            ("/home/bob/.ssh", false),
            ("/etc/passwd", false),
            ("/tmp", false),
        ] {
            assert_eq!(s.is_a_users(Path::new(path)), theirs, "{path}");
        }
        // The folder that all of them are in, with no other reason to look.
        let s = Scope {
            paths: vec!["/home/*/.ssh".into()],
            skip: Vec::new(),
        };
        assert!(!s.is_a_users(Path::new("/home")));
        assert!(s.is_a_users(Path::new("/home/eve")));
    }
}
