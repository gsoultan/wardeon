// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Which of the kernels on a host counts.
//!
//! A host keeps the last two or three, and packages made from the same source
//! hold no kernel at all, such as the headers that a compiler needs. Counting
//! them all would show each of a thousand vulnerabilities several times, most
//! of them in files that nobody runs. So only the kernel that runs counts.

use std::cmp::Ordering;
use std::collections::BTreeMap;

use crate::{Installed, Kind, compare};

/// The kernels of a host.
pub(crate) struct Kernels<'a> {
    kind: Kind,
    release: &'a str,
    /// What kernels there are were built from, as a list calls it, and the
    /// latest version of each that is installed.
    newest: BTreeMap<&'a str, &'a str>,
}

impl<'a> Kernels<'a> {
    /// Those among `packages`, on a host that runs `release`.
    pub(crate) fn of(kind: Kind, release: &'a str, packages: &[Installed<'a>]) -> Kernels<'a> {
        let mut all = Kernels {
            kind,
            release,
            newest: BTreeMap::new(),
        };
        for p in packages {
            let Some(key) = all.image(p).map(|(key, _)| key) else {
                continue;
            };
            let newest = all.newest.entry(key).or_insert(p.version);
            if compare(kind, p.version, newest) == Ordering::Greater {
                *newest = p.version;
            }
        }
        all
    }

    /// Whether what was built from `source` is a kernel, or goes with one.
    pub(crate) fn is_part(&self, source: &str) -> bool {
        match self.kind {
            Kind::Deb => {
                source == "linux"
                    || source.starts_with("linux-signed")
                    || self.newest.contains_key(source)
            }
            Kind::Rpm => is_rpm_kernel(source),
        }
    }

    /// What the list calls the kernel `p` is, if that is the one that runs.
    pub(crate) fn running(&self, p: &Installed<'a>) -> Option<&'a str> {
        let (key, runs) = self.image(p)?;
        runs.then_some(key)
    }

    /// The latest version that is installed of the kernel `key`.
    pub(crate) fn newest(&self, key: &str) -> Option<&'a str> {
        self.newest.get(key).copied()
    }

    /// What the list calls the kernel `p` is, and whether it runs. Nothing if
    /// it is none.
    fn image(&self, p: &Installed<'a>) -> Option<(&'a str, bool)> {
        let source = if p.source.is_empty() {
            p.name
        } else {
            p.source
        };
        match self.kind {
            Kind::Deb => {
                // `linux-image-6.8.0-45-generic`. What only brings the latest
                // one is called `linux-image-generic`.
                let of = p.name.strip_prefix("linux-modules-").or_else(|| {
                    let of = p.name.strip_prefix("linux-image-")?;
                    Some(of.strip_prefix("unsigned-").unwrap_or(of))
                })?;
                let is = of.starts_with(|c: char| c.is_ascii_digit()) && !of.ends_with("-dbgsym");
                is.then_some((unsigned(source)?, of == self.release))
            }
            Kind::Rpm => {
                let name = image_name(self.kind, p.name);
                let flavour = name.strip_prefix("kernel")?;
                let flavour = flavour.strip_prefix('-').unwrap_or(flavour);
                FLAVOURS
                    .contains(&flavour)
                    .then(|| (name, runs(self.release, flavour, p.version)))
            }
        }
    }
}

/// The flavours of the kernel that Red Hat and SUSE have.
const FLAVOURS: &[&str] = &[
    "",
    "rt",
    "64k",
    "rt-64k",
    "debug",
    "rt-debug",
    "default",
    // The same, with few drivers, for virtual machines.
    "default-base",
    "azure",
    "preempt",
    "64kb",
    "longterm",
];

/// Whether `package` of a system like Red Hat or SUSE holds a kernel, goes
/// with one, or neither.
pub(crate) fn rpm_kernel(package: &str) -> Option<bool> {
    is_rpm_kernel(package).then(|| {
        let flavour = package.strip_prefix("kernel").unwrap_or_default();
        FLAVOURS.contains(&flavour.strip_prefix('-').unwrap_or(flavour))
    })
}

/// The name of a kernel. Red Hat has the kernel itself in `kernel-core`.
fn image_name(kind: Kind, package: &str) -> &str {
    match kind {
        Kind::Deb => package,
        Kind::Rpm => package.strip_suffix("-core").unwrap_or(package),
    }
}

/// Firmware and patches for a kernel that runs have vulnerabilities of their
/// own.
fn is_rpm_kernel(source: &str) -> bool {
    let own = ["-firmware", "-livepatch", "-srpm-macros"];
    source.strip_prefix("kernel").is_some_and(|rest| {
        rest.is_empty() || rest.starts_with('-') && !own.iter().any(|o| rest.starts_with(o))
    })
}

/// Whether `release` is the kernel of `flavour` and `version`: for SUSE
/// `5.14.21-150500.55.19-default`, without the end of the version, and for
/// Red Hat `5.14.0-427.el9.x86_64`, with `+rt` behind it for a flavour.
fn runs(release: &str, flavour: &str, version: &str) -> bool {
    let version = version.split_once(':').map_or(version, |(_, v)| v);
    let begins = |whole: &str, part: &str| {
        let rest = whole.strip_prefix(part);
        !part.is_empty() && rest.is_some_and(|r| r.is_empty() || r.starts_with('.'))
    };
    if let Some((release, of)) = release.rsplit_once('+') {
        return of == flavour && begins(release, version);
    }
    match flavour {
        "" => begins(release, version),
        // Before 9 it had a version of its own.
        "rt" if version.contains(".rt") => begins(release, version),
        _ => {
            let flavour = flavour.strip_suffix("-base").unwrap_or(flavour);
            let of = release.strip_suffix(flavour);
            of.and_then(|r| r.strip_suffix('-'))
                .is_some_and(|r| begins(version, r))
        }
    }
}

/// What a list calls a kernel that was built from `source`. Debian signs it
/// as `linux-signed-amd64`. What Ubuntu signs comes with modules, which are
/// not signed and say it.
fn unsigned(source: &str) -> Option<&str> {
    match source.strip_prefix("linux-signed") {
        None => Some(source),
        Some("-amd64" | "-arm64" | "-i386" | "-armhf") => Some("linux"),
        Some(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p<'a>(name: &'a str, version: &'a str, source: &'a str) -> Installed<'a> {
        Installed {
            name,
            version,
            source,
            ..Installed::default()
        }
    }

    /// The names of what runs, as a list has them, and what is left out.
    fn split<'a>(
        kind: Kind,
        release: &'a str,
        all: &[Installed<'a>],
    ) -> (Vec<&'a str>, Vec<&'a str>) {
        let k = Kernels::of(kind, release, all);
        let part: Vec<_> = all
            .iter()
            .filter(|p| {
                k.is_part(if p.source.is_empty() {
                    p.name
                } else {
                    p.source
                })
            })
            .collect();
        let (runs, not): (Vec<_>, Vec<_>) = part.into_iter().partition(|p| k.running(p).is_some());
        (
            runs.iter().filter_map(|p| k.running(p)).collect(),
            not.iter().map(|p| p.name).collect(),
        )
    }

    #[test]
    fn only_the_kernel_that_runs_counts_on_debian() {
        let all = [
            p(
                "linux-image-6.12.48-amd64",
                "6.12.48-1",
                "linux-signed-amd64",
            ),
            p(
                "linux-image-6.12.57-amd64",
                "6.12.57-1",
                "linux-signed-amd64",
            ),
            p("linux-image-amd64", "6.12.57-1", "linux-signed-amd64"),
            p("linux-libc-dev", "6.12.57-1", "linux"),
            p("linux-base", "4.12", ""),
            p("firmware-linux-free", "20241210-2", "firmware-free"),
        ];
        let (runs, not) = split(Kind::Deb, "6.12.48-amd64", &all);
        assert_eq!(runs, ["linux"]);
        assert_eq!(
            not,
            [
                "linux-image-6.12.57-amd64",
                "linux-image-amd64",
                "linux-libc-dev"
            ]
        );
        let k = Kernels::of(Kind::Deb, "6.12.48-amd64", &all);
        assert_eq!(k.newest("linux"), Some("6.12.57-1"));
        // In a container it is the one of the host.
        assert!(split(Kind::Deb, "6.1.0", &all).0.is_empty());
    }

    #[test]
    fn only_the_kernel_that_runs_counts_on_ubuntu() {
        let all = [
            p(
                "linux-image-6.8.0-1021-aws",
                "6.8.0-1021.23",
                "linux-signed-aws",
            ),
            p("linux-modules-6.8.0-1021-aws", "6.8.0-1021.23", "linux-aws"),
            p(
                "linux-modules-extra-6.8.0-1021-aws",
                "6.8.0-1021.23",
                "linux-aws",
            ),
            p("linux-headers-6.8.0-1021-aws", "6.8.0-1021.23", "linux-aws"),
            p("linux-image-aws", "6.8.0-1021.23", "linux-meta-aws"),
            p("linux-firmware", "20240318", ""),
            p("linux-tools-common", "6.8.0-52.53", "linux"),
        ];
        let (runs, not) = split(Kind::Deb, "6.8.0-1021-aws", &all);
        assert_eq!(runs, ["linux-aws"]);
        assert_eq!(
            not,
            [
                "linux-image-6.8.0-1021-aws",
                "linux-modules-extra-6.8.0-1021-aws",
                "linux-headers-6.8.0-1021-aws",
                "linux-tools-common"
            ]
        );
    }

    #[test]
    fn a_kernel_without_a_signature_counts_and_what_debuggers_read_does_not() {
        let all = [
            p(
                "linux-image-unsigned-6.8.0-52-generic",
                "6.8.0-52.53",
                "linux",
            ),
            p(
                "linux-image-unsigned-6.8.0-60-generic-dbgsym",
                "6.8.0-60.63",
                "linux",
            ),
        ];
        let (runs, not) = split(Kind::Deb, "6.8.0-52-generic", &all);
        assert_eq!(runs, ["linux"]);
        assert_eq!(not.len(), 1);
        // Else it would say that a restart is enough.
        let k = Kernels::of(Kind::Deb, "6.8.0-52-generic", &all);
        assert_eq!(k.newest("linux"), Some("6.8.0-52.53"));
    }

    #[test]
    fn only_the_kernel_that_runs_counts_on_red_hat() {
        let of = |version: &'static str| {
            ["kernel", "kernel-core", "kernel-modules", "kernel-rt-core"]
                .map(|n| p(n, version, "kernel"))
        };
        let (old, new) = (of("5.14.0-427.el9"), of("5.14.0-503.11.1.el9_5"));
        let more = [
            p("kernel-tools", "5.14.0-427.el9", "kernel"),
            p("bpftool", "7.4.0-503.11.1.el9_5", "kernel"),
            p("kernel-srpm-macros", "1.0-13.el9", ""),
        ];
        let all: Vec<_> = old.into_iter().chain(new).chain(more).collect();
        let (runs, not) = split(Kind::Rpm, "5.14.0-427.el9.x86_64", &all);
        assert_eq!(runs, ["kernel", "kernel"]);
        assert_eq!(not.len(), 8, "{not:?}");
        let (runs, _) = split(Kind::Rpm, "5.14.0-427.el9.x86_64+rt", &all);
        assert_eq!(runs, ["kernel-rt"]);
        let k = Kernels::of(Kind::Rpm, "", &all);
        assert_eq!(k.newest("kernel"), Some("5.14.0-503.11.1.el9_5"));
        // That of 9.4 is another, though it begins the same.
        assert!(
            split(Kind::Rpm, "5.14.0-427.el9_4.x86_64", &all)
                .0
                .is_empty()
        );
        assert!(!k.is_part("kernel-srpm-macros") && !k.is_part("kernelshark"));

        let rt = [p(
            "kernel-rt-core",
            "4.18.0-553.rt7.342.el8_10",
            "kernel-rt",
        )];
        let release = "4.18.0-553.rt7.342.el8_10.x86_64";
        assert_eq!(split(Kind::Rpm, release, &rt).0, ["kernel-rt"]);
    }

    #[test]
    fn only_the_kernel_that_runs_counts_on_suse() {
        let all = [
            p("kernel-default", "5.14.21-150500.55.19.1", ""),
            p("kernel-default", "5.14.21-150500.55.110.1", ""),
            p("kernel-azure", "5.14.21-150500.55.19.1", ""),
            p(
                "kernel-default-base",
                "5.14.21-150500.55.19.1.150500.6.6.1",
                "",
            ),
            p(
                "kernel-default-devel",
                "5.14.21-150500.55.19.1",
                "kernel-default",
            ),
            p("kernel-firmware-all", "20230724", "kernel-firmware"),
        ];
        let release = "5.14.21-150500.55.19-default";
        let (runs, not) = split(Kind::Rpm, release, &all);
        assert_eq!(runs, ["kernel-default", "kernel-default-base"]);
        assert_eq!(not.len(), 3, "{not:?}");
        let k = Kernels::of(Kind::Rpm, release, &all);
        assert_eq!(k.newest("kernel-default"), Some("5.14.21-150500.55.110.1"));
    }
}
