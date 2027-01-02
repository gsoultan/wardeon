// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What OSV calls the systems there is a list for.

use wardeon_vuln::System;

/// The system `ecosystem` is, and whether only who pays for it gets what is
/// in there. Most of them are something else: other systems, and editions of
/// these with numbers of their own.
pub fn of(ecosystem: &str) -> Option<(System, bool)> {
    let (family, rest) = ecosystem.split_once(':')?;
    let (id, version, paid) = match family {
        "Debian" => ("debian", rest.to_owned(), false),
        "Ubuntu" => {
            let (paid, rest) = match rest.strip_prefix("Pro:") {
                Some(rest) => (true, rest),
                None => (false, rest),
            };
            let version = rest.strip_suffix(":LTS").unwrap_or(rest);
            ("ubuntu", version.to_owned(), paid)
        }
        "AlmaLinux" => ("almalinux", rest.to_owned(), false),
        "Rocky Linux" => ("rocky", rest.to_owned(), false),
        "Red Hat" => {
            let (product, rest) = rest.split_once(':')?;
            let paid = match product {
                "enterprise_linux" => false,
                // For those whose time is over.
                "rhel_els" => true,
                _ => return None,
            };
            let version = rest.split(':').next()?;
            ("rhel", version.to_owned(), paid)
        }
        "openSUSE" => match rest.strip_prefix("Leap ") {
            Some(version) => ("opensuse-leap", version.to_owned(), false),
            None if rest == "Tumbleweed" => ("opensuse-tumbleweed", String::new(), false),
            None => return None,
        },
        "SUSE" => {
            let (version, paid) = suse(rest)?;
            ("sles", version, paid)
        }
        _ => return None,
    };
    System::of(id, &version).map(|s| (s, paid))
}

/// The version of SUSE Linux Enterprise that `product` is or goes on, such as
/// `15.6` for `Linux Enterprise Module for Basesystem 15 SP6`. What is fixed
/// after its time has an ending, such as `-LTSS`.
fn suse(product: &str) -> Option<(String, bool)> {
    let of = product.strip_prefix("Linux Enterprise ").or_else(|| {
        // It has the same numbers.
        product.starts_with("Package Hub ").then_some(product)
    })?;
    // This is another system, with numbers that look alike.
    if of.starts_with("Micro") {
        return None;
    }
    let paid = of.contains("LTSS") || of.contains("ESPOS") || of.contains("-BCL");
    let digit = |w: &&str| w.starts_with(|c: char| c.is_ascii_digit());
    let mut words = of.split([' ', '-']).skip_while(|w| !digit(w));
    let major = words.next()?;
    let version = match words.next().and_then(|w| w.strip_prefix("SP")) {
        Some(pack) => format!("{major}.{pack}"),
        None => major.to_owned(),
    };
    Some((version, paid))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn they_are_called_as_hosts_call_themselves() {
        for (ecosystem, want) in [
            ("Debian:13", Some(("debian-13", false))),
            ("Ubuntu:24.04:LTS", Some(("ubuntu-24.04", false))),
            ("Ubuntu:25.10", Some(("ubuntu-25.10", false))),
            ("Ubuntu:Pro:20.04:LTS", Some(("ubuntu-20.04", true))),
            ("Ubuntu:Pro:FIPS:20.04:LTS", None),
            ("Ubuntu:Nvidia-BlueField:22.04:LTS", None),
            ("AlmaLinux:9", Some(("almalinux-9", false))),
            ("Rocky Linux:10", Some(("rocky-10", false))),
            (
                "Red Hat:enterprise_linux:9::appstream",
                Some(("rhel-9", false)),
            ),
            ("Red Hat:enterprise_linux:10.2", Some(("rhel-10", false))),
            ("Red Hat:rhel_els:7", Some(("rhel-7", true))),
            ("Red Hat:rhel_eus:9.4::appstream", None),
            ("Red Hat:openshift:4.16::el9", None),
            ("openSUSE:Leap 15.6", Some(("opensuse-leap-15.6", false))),
            ("openSUSE:Leap Micro 5.3", None),
            ("openSUSE:Tumbleweed", Some(("opensuse-tumbleweed", false))),
            (
                "SUSE:Linux Enterprise Server 15 SP6",
                Some(("sles-15.6", false)),
            ),
            (
                "SUSE:Linux Enterprise Server 15 SP4-LTSS",
                Some(("sles-15.4", true)),
            ),
            (
                "SUSE:Linux Enterprise Server LTSS Extended Security 12 SP5",
                Some(("sles-12.5", true)),
            ),
            (
                "SUSE:Linux Enterprise Module for Basesystem 15 SP7",
                Some(("sles-15.7", false)),
            ),
            (
                "SUSE:Linux Enterprise High Performance Computing 15-ESPOS",
                Some(("sles-15", true)),
            ),
            (
                "SUSE:Linux Enterprise Server 16.0",
                Some(("sles-16.0", false)),
            ),
            ("SUSE:Package Hub 15 SP6", Some(("sles-15.6", false))),
            ("SUSE:Linux Enterprise Micro 5.5", None),
            ("SUSE:Linux Micro 6.0", None),
            ("SUSE:Manager Server 4.3", None),
            ("Alpine:v3.20", None),
            ("npm", None),
            ("", None),
        ] {
            let got = of(ecosystem);
            let got = got.as_ref().map(|(s, paid)| (s.name.as_str(), *paid));
            assert_eq!(got, want, "{ecosystem}");
        }
    }
}
