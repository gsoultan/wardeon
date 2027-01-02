// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Which systems there is a list for.

/// How a system numbers its packages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Debian and what is made of it.
    Deb,
    /// Red Hat, SUSE and what is made of them.
    Rpm,
}

/// What the packages in a list are called.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Names {
    /// By the source they were built from.
    Source,
    /// By their own name.
    Package,
    /// Most by their source, and some by their own name.
    Either,
}

/// A system there may be a list for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct System {
    /// The name of its list, such as `debian-13`.
    pub name: String,
    /// How its packages are numbered.
    pub kind: Kind,
    /// What its list calls them.
    pub names: Names,
}

impl System {
    /// The one that calls itself `id` and `version` in its `os-release`.
    #[must_use]
    pub fn of(id: &str, version: &str) -> Option<System> {
        let major = version.split('.').next().unwrap_or("");
        let (family, version, kind, names) = match id {
            // Raspberry Pi OS takes its packages from Debian.
            "debian" | "raspbian" => ("debian", major, Kind::Deb, Names::Source),
            "ubuntu" => ("ubuntu", version, Kind::Deb, Names::Source),
            "rhel" => ("rhel", major, Kind::Rpm, Names::Package),
            // These were built from Red Hat's own. What came after them, CentOS
            // Stream, is ahead of it.
            "centos" if matches!(major, "6" | "7") => ("rhel", major, Kind::Rpm, Names::Package),
            "almalinux" => ("almalinux", major, Kind::Rpm, Names::Package),
            "rocky" => ("rocky", major, Kind::Rpm, Names::Either),
            "opensuse-leap" => ("opensuse-leap", version, Kind::Rpm, Names::Source),
            "opensuse-tumbleweed" => ("opensuse-tumbleweed", "", Kind::Rpm, Names::Source),
            "sles" | "sled" | "sles_sap" => ("sles", version, Kind::Rpm, Names::Source),
            _ => return None,
        };
        let rolling = family == "opensuse-tumbleweed";
        // It becomes the name of a file, and an agent says it.
        let plain = |v: &str| v.len() <= 8 && v.bytes().all(|b| b.is_ascii_digit() || b == b'.');
        let starts = version.starts_with(|c: char| c.is_ascii_digit());
        if !rolling && !(starts && plain(version)) {
            return None;
        }
        let name = if rolling {
            family.to_owned()
        } else {
            format!("{family}-{version}")
        };
        Some(System { name, kind, names })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_system_has_the_list_of_what_it_is_made_of() {
        for (id, version, want) in [
            ("debian", "13", Some("debian-13")),
            ("raspbian", "12", Some("debian-12")),
            ("ubuntu", "24.04", Some("ubuntu-24.04")),
            ("rhel", "9.4", Some("rhel-9")),
            ("centos", "7", Some("rhel-7")),
            ("centos", "9", None),
            ("almalinux", "10.1", Some("almalinux-10")),
            ("rocky", "8.10", Some("rocky-8")),
            ("opensuse-leap", "15.6", Some("opensuse-leap-15.6")),
            (
                "opensuse-tumbleweed",
                "20261230",
                Some("opensuse-tumbleweed"),
            ),
            ("sles", "15.6", Some("sles-15.6")),
            ("sled", "15.6", Some("sles-15.6")),
            ("windows", "10.0", None),
            ("arch", "", None),
            ("", "", None),
            // Debian that is not released yet says no version.
            ("debian", "", None),
            ("ubuntu", "../../x", None),
            ("ubuntu", "..", None),
            ("ubuntu", "24.04.04.04", None),
        ] {
            let got = System::of(id, version).map(|s| s.name);
            assert_eq!(got.as_deref(), want, "{id} {version}");
        }
    }
}
