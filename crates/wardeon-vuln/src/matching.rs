// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What is on a host, compared with a list.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{self, Read, Seek};

use crate::kernel;
use crate::list::{Fix, List};
use crate::version::stream;
use crate::{Cve, Kind, Names, System, Table, compare};

/// The most that is said of one host. One that was never updated has a few
/// thousand.
pub const MAX_MATCHES: usize = 20_000;

/// A package that is on a host.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Installed<'a> {
    /// Its name.
    pub name: &'a str,
    /// Its version.
    pub version: &'a str,
    /// What it was built from, if that has another name.
    pub source: &'a str,
    /// The version of that, if it is another one.
    pub source_version: &'a str,
    /// The module of Red Hat it came with, such as `nodejs:18`.
    pub module: &'a str,
}

/// Packages that were built from the same, and so have the same in them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Group {
    /// What they were built from.
    pub name: String,
    /// The version that is installed.
    pub version: String,
    /// What they are called.
    pub packages: Vec<String>,
    /// The versions that something is gone in.
    pub fixes: Vec<Fixed>,
}

/// A version in which something is gone.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Fixed {
    /// It.
    pub version: String,
    /// Only who pays for it has it.
    pub paid: bool,
}

/// A vulnerability that is on a host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Match {
    /// Which.
    pub cve: Cve,
    /// Which of the groups has it.
    pub group: usize,
    /// Which of the group's `fixes` it is gone in, if it is in any.
    pub fix: Option<usize>,
    /// The version it is gone in is installed. What runs is still the other.
    pub restart: bool,
}

/// What is wrong with a host.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Affected {
    /// The packages that have something.
    pub groups: Vec<Group>,
    /// What each has, in the order of the groups and then of the numbers.
    pub matches: Vec<Match>,
    /// How many more there are.
    pub left_out: usize,
}

/// What of a package is looked up.
#[derive(Clone, Copy)]
struct Wanted<'a> {
    /// The name that the list has.
    key: &'a str,
    version: &'a str,
    /// What it is told with: what it was built from, and the version of that.
    group: (&'a str, &'a str),
    package: &'a str,
    module: &'a str,
    /// The latest version that is installed, if it is a kernel.
    newest: Option<&'a str>,
}

/// Finds what `list` knows of `packages`, on a host that is `system` and runs
/// the kernel `release`, as `uname -r` says it.
///
/// # Errors
/// If the list cannot be read.
pub fn find<R: Read + Seek>(
    system: &System,
    release: &str,
    packages: &[Installed<'_>],
    list: &mut Table<R>,
) -> io::Result<Affected> {
    let host = Host {
        system,
        kernels: kernel::Kernels::of(system.kind, release, packages),
        sources: sources(system, packages),
    };
    let mut wanted = Vec::with_capacity(packages.len());
    for p in packages {
        host.wanted(p, |w| wanted.push(w));
    }
    // In the order of the list, which then is read once from start to end.
    wanted.sort_by_key(|w| (w.key, w.version, w.module, w.group, w.package));

    let mut groups: BTreeMap<(&str, &str), Found> = BTreeMap::new();
    for same in wanted.chunk_by(|a, b| a.key == b.key) {
        let Some(first) = same.first() else { continue };
        let Some(value) = list.get(first.key.as_bytes())? else {
            continue;
        };
        let broken = || io::Error::new(io::ErrorKind::InvalidData, "the list is damaged");
        let known = List::decode(value).ok_or_else(broken)?;
        for same in same.chunk_by(|a, b| (a.version, a.module) == (b.version, b.module)) {
            let Some(first) = same.first() else { continue };
            let has = affected(system.kind, first, &known);
            if has.is_empty() {
                continue;
            }
            for w in same {
                let g = groups.entry(w.group).or_default();
                g.packages.insert(w.package);
                // That of a part with a number of its own says less.
                let main = plain(system.kind, w.version) == w.group.1;
                g.add(&has, &known, main);
            }
        }
    }
    Ok(Found::all(system.kind, groups))
}

/// What is looked at while packages are looked up.
struct Host<'h, 'a> {
    system: &'h System,
    kernels: kernel::Kernels<'a>,
    sources: HashMap<(&'a str, &'a str), &'a str>,
}

/// The whole version of what packages were built from, by its name and its
/// version as an rpm says it, which is without the epoch. A package that has
/// the same version has it whole.
fn sources<'a>(
    system: &System,
    packages: &[Installed<'a>],
) -> HashMap<(&'a str, &'a str), &'a str> {
    let all = packages.iter().filter(|p| p.source_version.is_empty());
    let of = |p: &Installed<'a>| ((source(p), plain(Kind::Rpm, p.version)), p.version);
    match system.names {
        Names::Either => all.map(of).collect(),
        Names::Source | Names::Package => HashMap::new(),
    }
}

fn source<'a>(p: &Installed<'a>) -> &'a str {
    if p.source.is_empty() {
        p.name
    } else {
        p.source
    }
}

/// `version` without what an rpm says in front of it for versions that do not
/// follow each other. Who publishes them says it or not.
fn plain(kind: Kind, version: &str) -> &str {
    match kind {
        Kind::Deb => version,
        Kind::Rpm => version.split_once(':').map_or(version, |(_, v)| v),
    }
}

impl<'a> Host<'_, 'a> {
    /// Gives `to` what of `p` is looked up.
    fn wanted(&self, p: &Installed<'a>, mut to: impl FnMut(Wanted<'a>)) {
        let source = source(p);
        let kind = self.system.kind;
        if self.kernels.is_part(source) {
            // Of those that are installed one runs, and the others are files.
            let Some(key) = self.kernels.running(p) else {
                return;
            };
            let w = Wanted {
                key,
                version: p.version,
                group: (key, plain(kind, p.version)),
                package: p.name,
                module: "",
                newest: self.kernels.newest(key),
            };
            to(w);
            if self.system.names == Names::Either && source != key {
                to(Wanted { key: source, ..w });
            }
            return;
        }
        let own = if p.source_version.is_empty() {
            p.version
        } else {
            p.source_version
        };
        let w = Wanted {
            key: p.name,
            version: p.version,
            group: (source, plain(kind, own)),
            package: p.name,
            module: p.module,
            newest: None,
        };
        match self.system.names {
            Names::Package => to(w),
            Names::Source => to(Wanted {
                key: source,
                version: own,
                ..w
            }),
            Names::Either => {
                to(w);
                // A number without its epoch is lower than all that have one.
                let whole = self.sources.get(&(source, plain(kind, own)));
                if let Some(version) = whole.filter(|_| source != p.name) {
                    to(Wanted {
                        key: source,
                        version,
                        ..w
                    });
                }
            }
        }
    }
}

/// What a package has: which vulnerability, which fix it is gone in, and
/// whether that is there and waits for a restart.
type Has = (Cve, Option<usize>, bool);

/// What `known` says is in the version of `w`.
fn affected(kind: Kind, w: &Wanted<'_>, known: &List<'_>) -> Vec<Has> {
    // Few versions fix many things, so each is compared once.
    let runs = Judge::new(kind, w.version, known, |f| is_for(w, f));
    let newest = w.newest.map(|n| Judge::new(kind, n, known, |_| true));
    let mut all = Vec::new();
    let mut rows = known.rows().peekable();
    let mut fixes: Vec<usize> = Vec::new();
    while let Some((cve, first)) = rows.next() {
        fixes.clear();
        fixes.extend(first);
        while let Some((_, more)) = rows.next_if(|(c, _)| *c == cve) {
            fixes.extend(more);
        }
        if first.is_none() && fixes.is_empty() {
            all.push((cve, None, false));
        } else if let Some(fix) = runs.missing(&fixes) {
            let restart = newest.as_ref().is_some_and(|n| n.missing(&fixes).is_none());
            all.push((cve, Some(fix), restart));
        }
    }
    all
}

/// One version, held against each that fixes something.
struct Judge<'k> {
    kind: Kind,
    fixes: &'k [Fix<'k>],
    states: Vec<State>,
}

/// What a fix is to a version.
#[derive(Clone, Copy, Default)]
struct State {
    /// It is for the same.
    counts: bool,
    /// For the same release too, where several are kept side by side.
    near: bool,
    /// The version has it.
    there: bool,
}

impl<'k> Judge<'k> {
    fn new(
        kind: Kind,
        version: &str,
        known: &'k List<'k>,
        counts: impl Fn(&Fix<'k>) -> bool,
    ) -> Judge<'k> {
        let stream = match kind {
            Kind::Deb => None,
            Kind::Rpm => stream(version),
        };
        let of = |f: &Fix<'k>| State {
            counts: counts(f),
            near: stream.is_some() && crate::version::stream(f.version) == stream,
            there: compare(kind, version, f.version) != Ordering::Less,
        };
        Judge {
            kind,
            fixes: &known.fixes,
            states: known.fixes.iter().map(of).collect(),
        }
    }

    /// Which of `fixes` the version waits for, if one is for it and it has
    /// none. That is the lowest, of those for its own release if there are any.
    fn missing(&self, fixes: &[usize]) -> Option<usize> {
        let state = |i: &usize| self.states.get(*i).copied().unwrap_or_default();
        let near = fixes.iter().any(|i| state(i).counts && state(i).near);
        let counts = |i: &&usize| state(i).counts && (state(i).near || !near);
        let all = || fixes.iter().filter(counts);
        if all().any(|i| state(i).there) {
            return None;
        }
        let version = |i: &usize| self.fixes.get(*i).map_or("", |f| f.version);
        all()
            .min_by(|a, b| compare(self.kind, version(a), version(b)))
            .copied()
    }
}

/// Whether `f` is a later version of what `w` is, and not of the same name in
/// another module: 20.1 does not fix what 18.2 has.
fn is_for(w: &Wanted<'_>, f: &Fix<'_>) -> bool {
    let of_module = !w.module.is_empty() || w.version.contains(".module");
    match f.module {
        "" => !of_module,
        _ if !of_module => false,
        m if m != "*" && !w.module.is_empty() => m == w.module,
        // One of both says no module. Those of one have the same number in
        // front.
        _ => major(w.version) == major(f.version),
    }
}

fn major(version: &str) -> &str {
    let rest = version.split_once(':').map_or(version, |(_, rest)| rest);
    rest.split(['.', '-']).next().unwrap_or("")
}

/// A group while it is put together.
#[derive(Default)]
struct Found<'a> {
    packages: BTreeSet<&'a str>,
    matches: BTreeMap<Cve, Fate>,
}

/// What becomes of a vulnerability in a group.
struct Fate {
    fix: Option<Fixed>,
    restart: bool,
    /// It was said of a package that has the number of the group.
    main: bool,
}

impl<'a> Found<'a> {
    fn add(&mut self, has: &[Has], known: &List<'_>, main: bool) {
        for (cve, fix, restart) in has {
            if self.matches.get(cve).is_some_and(|f| f.main || !main) {
                continue;
            }
            let fix = fix.and_then(|i| known.fixes.get(i)).map(|f| Fixed {
                version: f.version.to_owned(),
                paid: f.paid,
            });
            let fate = Fate {
                fix,
                restart: *restart,
                main,
            };
            self.matches.insert(*cve, fate);
        }
    }

    fn all(kind: Kind, groups: BTreeMap<(&'a str, &'a str), Found<'a>>) -> Affected {
        let mut all = Affected::default();
        for ((name, version), found) in groups {
            let left = MAX_MATCHES - all.matches.len();
            all.left_out += found.matches.len().saturating_sub(left);
            if left == 0 {
                continue;
            }
            let mut known: BTreeMap<Fixed, usize> = BTreeMap::new();
            let mut fixes: Vec<Fixed> = Vec::new();
            let group = all.groups.len();
            for (cve, fate) in found.matches.into_iter().take(left) {
                let fix = fate.fix.map(|mut f| {
                    f.version = plain(kind, &f.version).to_owned();
                    *known.entry(f).or_insert_with_key(|f| {
                        fixes.push(f.clone());
                        fixes.len() - 1
                    })
                });
                all.matches.push(Match {
                    cve,
                    group,
                    fix,
                    restart: fate.restart,
                });
            }
            all.groups.push(Group {
                name: name.to_owned(),
                version: version.to_owned(),
                packages: found.packages.into_iter().map(str::to_owned).collect(),
                fixes,
            });
        }
        all
    }
}

/// Whether anything of a host is ever looked up in the list of `system` by
/// `name`, so that a list leaves out what nobody asks for: what is for who
/// looks for bugs, and what goes with a kernel and is none.
#[must_use]
pub fn is_listed(system: &System, name: &str) -> bool {
    match system.kind {
        Kind::Deb => true,
        Kind::Rpm => {
            let debug = name.contains("-debuginfo") || name.ends_with("-debugsource");
            !debug && kernel::rpm_kernel(name) != Some(false)
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use std::io::Cursor;

    use super::*;
    use crate::{Rows, Writer};

    type Row<'a> = (&'a str, &'a str, &'a str, &'a str, bool);

    fn cve(name: &str) -> Cve {
        name.parse().unwrap()
    }

    /// A list of rows of package, number, version, module and whether it is
    /// paid for.
    fn list(rows: &[Row<'static>]) -> Table<Cursor<Vec<u8>>> {
        let mut all: BTreeMap<&str, Vec<_>> = BTreeMap::new();
        for (package, number, version, module, paid) in rows {
            let fix = (!version.is_empty()).then_some(Fix {
                version,
                module,
                paid: *paid,
            });
            all.entry(package).or_default().push((cve(number), fix));
        }
        let mut w = Writer::default();
        for (package, rows) in all {
            let rows = Rows::new(rows).unwrap();
            w.add(package.as_bytes(), &rows.encode()).unwrap();
        }
        Table::open(Cursor::new(w.finish().unwrap())).unwrap()
    }

    fn p<'a>(name: &'a str, version: &'a str, source: &'a str) -> Installed<'a> {
        Installed {
            name,
            version,
            source,
            ..Installed::default()
        }
    }

    /// As lines of package, version, number and the version it is gone in.
    fn lines(all: &Affected) -> Vec<String> {
        let line = |m: &Match| {
            let g = &all.groups[m.group];
            let mut line = format!("{} {} {}", g.name, g.version, m.cve);
            if let Some(f) = m.fix {
                let f = &g.fixes[f];
                line += &format!(" {}{}", f.version, if f.paid { " paid" } else { "" });
            }
            line + if m.restart { " restart" } else { "" }
        };
        all.matches.iter().map(line).collect()
    }

    fn debian() -> System {
        System::of("debian", "13").unwrap()
    }

    #[test]
    fn what_was_built_from_the_same_is_told_once() {
        let mut list = list(&[
            ("openssl", "CVE-2024-0001", "3.0.2-5", "", false),
            ("openssl", "CVE-2024-0002", "3.0.2-3", "", false),
            ("openssl", "CVE-2024-0003", "", "", false),
            ("openssl", "CVE-2024-0004", "3.0.2-5+esm1", "", true),
            ("curl", "CVE-2024-0001", "9", "", false),
            ("zlib", "CVE-2024-0001", "9", "", false),
        ]);
        let all = [
            p("libssl3", "3.0.2-4", "openssl"),
            p("openssl", "3.0.2-4", ""),
            p("zlib1g", "1:1.2", "zlib"),
            p("curly", "1", ""),
            p("zz", "1", ""),
        ];
        let got = find(&debian(), "", &all, &mut list).unwrap();
        assert_eq!(
            lines(&got),
            [
                "openssl 3.0.2-4 CVE-2024-0001 3.0.2-5",
                "openssl 3.0.2-4 CVE-2024-0003",
                "openssl 3.0.2-4 CVE-2024-0004 3.0.2-5+esm1 paid",
            ]
        );
        assert_eq!(got.groups[0].packages, ["libssl3", "openssl"]);
        assert_eq!(got.left_out, 0);
    }

    #[test]
    fn the_version_of_what_it_was_built_from_counts_where_the_list_has_that() {
        let mut list = list(&[("gcc-defaults", "CVE-2024-0001", "1.220", "", false)]);
        let gcc = Installed {
            source_version: "1.219",
            ..p("gcc", "4:14.2.0-1", "gcc-defaults")
        };
        let got = find(&debian(), "", &[gcc], &mut list).unwrap();
        assert_eq!(lines(&got), ["gcc-defaults 1.219 CVE-2024-0001 1.220"]);
        let gcc = Installed {
            source_version: "1.220",
            ..gcc
        };
        let got = find(&debian(), "", &[gcc], &mut list).unwrap();
        assert!(got.matches.is_empty() && got.groups.is_empty());
    }

    #[test]
    fn a_kernel_that_waits_for_a_restart_says_so() {
        let mut list = list(&[
            ("linux", "CVE-2024-0001", "6.12.57-1", "", false),
            ("linux", "CVE-2024-0002", "6.12.60-1", "", false),
            ("linux", "CVE-2024-0003", "6.12.48-1", "", false),
            ("linux", "CVE-2024-0004", "", "", false),
        ]);
        let of = |name, version| p(name, version, "linux-signed-amd64");
        let all = [
            of("linux-image-6.12.48-amd64", "6.12.48-1"),
            of("linux-image-6.12.57-amd64", "6.12.57-1"),
            p("linux-libc-dev", "6.12.40-1", "linux"),
        ];
        let got = find(&debian(), "6.12.48-amd64", &all, &mut list).unwrap();
        assert_eq!(
            lines(&got),
            [
                "linux 6.12.48-1 CVE-2024-0001 6.12.57-1 restart",
                "linux 6.12.48-1 CVE-2024-0002 6.12.60-1",
                "linux 6.12.48-1 CVE-2024-0004",
            ]
        );
        assert_eq!(got.groups[0].packages, ["linux-image-6.12.48-amd64"]);
    }

    #[test]
    fn a_module_of_red_hat_is_compared_with_itself() {
        let (v18, v20) = ("1:18.19.0-1.module+el8.9.0", "1:20.11.0-1.module+el8.9.0");
        let mut list = list(&[
            ("nodejs", "CVE-2024-0001", v18, "nodejs:18", false),
            ("nodejs", "CVE-2024-0001", v20, "nodejs:20", false),
            ("nodejs", "CVE-2024-0002", v20, "nodejs:20", false),
            ("nodejs", "CVE-2024-0003", v18, "*", false),
            (
                "npm",
                "CVE-2024-0001",
                "1:10.2.3-1.module+el8.9.0",
                "nodejs:20",
                false,
            ),
            ("perl", "CVE-2024-0001", "4:5.26.3-9", "", false),
        ]);
        let of = |name, version, module| Installed {
            module,
            ..p(name, version, "")
        };
        let rocky = System::of("rocky", "8.10").unwrap();
        let mut got = |all: &[Installed<'_>]| lines(&find(&rocky, "", all, &mut list).unwrap());
        let old = "1:18.17.0-1.module+el8.8.0";
        let want = ["0001", "0003"].map(|n| {
            let (old, v18) = (plain(Kind::Rpm, old), plain(Kind::Rpm, v18));
            format!("nodejs {old} CVE-2024-{n} {v18}")
        });
        assert_eq!(got(&[of("nodejs", old, "nodejs:18")]), want);
        // An agent on a host whose rpm does not say the module.
        assert_eq!(got(&[of("nodejs", old, "")]), want);
        assert!(got(&[of("nodejs", v18, "nodejs:18")]).is_empty());
        // The npm of 18 is not that of 20.
        let npm = "1:9.6.7-1.module+el8.8.0";
        assert!(got(&[of("npm", npm, "nodejs:18")]).is_empty());
        // What came without a module is not what came with one.
        assert!(got(&[of("nodejs", "1:18.17.0-1nodesource", "")]).is_empty());
        let perl = "4:5.26.1-1.module+el8.3.0";
        assert!(got(&[of("perl", perl, "perl:5.26")]).is_empty());
        assert_eq!(got(&[of("perl", "4:5.26.1-1", "")]).len(), 1);
    }

    #[test]
    fn what_is_fixed_for_one_release_says_nothing_of_the_next() {
        let (old, new) = ("5.14.0-570.42.2.el9_6", "5.14.0-611.5.1.el9_7");
        let mut list = list(&[
            ("tool", "CVE-2024-0001", old, "", false),
            ("tool", "CVE-2024-0001", new, "", false),
            ("tool", "CVE-2024-0002", old, "", false),
        ]);
        let alma = System::of("almalinux", "9.7").unwrap();
        let mut got = |version: &str| {
            let got = find(&alma, "", &[p("tool", version, "")], &mut list).unwrap();
            lines(&got)
        };
        let want = |v: &str, n: &str, f: &str| format!("tool {v} CVE-2024-{n} {f}");
        // Later than what 9.6 has it fixed in, and made before that was.
        let v = "5.14.0-611.1.1.el9_7";
        assert_eq!(got(v), [want(v, "0001", new)]);
        let v = "5.14.0-503.1.1.el9_5";
        assert_eq!(got(v), [want(v, "0001", old), want(v, "0002", old)]);
        let v = "5.14.0-570.1.1.el9_6";
        assert_eq!(got(v), [want(v, "0001", old), want(v, "0002", old)]);
        for v in [old, new, "5.14.0-570.50.1.el9_6", "5.14.0-700.1.1.el9_8"] {
            assert!(got(v).is_empty(), "{v}");
        }
    }

    #[test]
    fn rocky_names_a_package_or_what_it_was_built_from() {
        let mut list = list(&[
            ("perl", "CVE-2024-0001", "4:5.32.1-481", "", false),
            ("perl-Encode", "CVE-2024-0002", "4:3.08-463", "", false),
            ("kernel", "CVE-2024-0003", "0:5.14.0-500.el9_5", "", false),
        ]);
        let encode = Installed {
            source_version: "5.32.1-480",
            ..p("perl-Encode", "4:3.08-462", "perl")
        };
        let libs = p("perl-libs", "4:5.32.1-480", "perl");
        let rocky = System::of("rocky", "9.4").unwrap();
        let mut got = |all: &[Installed<'_>]| {
            let release = "5.14.0-427.el9_4.x86_64+rt";
            find(&rocky, release, all, &mut list).unwrap()
        };
        let all = got(&[encode, libs]);
        assert_eq!(
            lines(&all),
            [
                "perl 5.32.1-480 CVE-2024-0001 5.32.1-481",
                "perl 5.32.1-480 CVE-2024-0002 3.08-463",
            ]
        );
        assert_eq!(all.groups[0].packages, ["perl-Encode", "perl-libs"]);
        // Nobody says the epoch of its source, without which each is later.
        assert_eq!(got(&[encode]).matches.len(), 1);
        let rt = [p("kernel-rt-core", "5.14.0-427.el9_4", "kernel")];
        assert_eq!(
            lines(&got(&rt)),
            ["kernel-rt 5.14.0-427.el9_4 CVE-2024-0003 5.14.0-500.el9_5"]
        );
    }

    /// Else the group would have one version, and be gone in that of a part.
    #[test]
    fn a_part_with_a_number_of_its_own_says_less_than_what_it_is_of() {
        let mut list = list(&[
            ("a-part", "CVE-2024-0001", "1.0-2", "", false),
            ("a-part", "CVE-2024-0002", "1.0-2", "", false),
            ("tool", "CVE-2024-0001", "5.0-2", "", false),
            ("z-part", "CVE-2024-0001", "3.0-2", "", false),
        ]);
        let part = |name, version| Installed {
            source_version: "5.0-1",
            ..p(name, version, "tool")
        };
        let all = [
            part("a-part", "1.0-1"),
            p("tool", "5.0-1", ""),
            part("z-part", "3.0-1"),
        ];
        let rocky = System::of("rocky", "9.4").unwrap();
        let got = find(&rocky, "", &all, &mut list).unwrap();
        assert_eq!(
            lines(&got),
            [
                "tool 5.0-1 CVE-2024-0001 5.0-2",
                "tool 5.0-1 CVE-2024-0002 1.0-2"
            ]
        );
    }

    #[test]
    fn what_nobody_asks_for_is_not_listed() {
        let of = |id, version, name| is_listed(&System::of(id, version).unwrap(), name);
        for name in ["kernel", "kernel-core", "kernel-rt", "glibc", "kernelshark"] {
            assert!(of("rocky", "9", name) || name == "kernel-core", "{name}");
        }
        for name in [
            "glibc-debuginfo",
            "glibc-debuginfo-common",
            "glibc-debugsource",
            "kernel-devel",
            "kernel-tools-libs",
        ] {
            assert!(!of("rocky", "9", name), "{name}");
        }
        assert!(of("sles", "15.6", "kernel-firmware"));
        assert!(of("ubuntu", "24.04", "linux-hwe-6.8"));
    }

    #[test]
    fn packages_of_one_build_are_told_together_on_red_hat_too() {
        let mut list = list(&[
            ("glibc", "CVE-2024-0001", "2.34-100", "", false),
            ("glibc-common", "CVE-2024-0001", "2.34-100", "", false),
            ("glibc-common", "CVE-2024-0002", "2.34-100", "", false),
        ]);
        let all = [
            p("glibc", "2.34-83", "glibc"),
            p("glibc-common", "2.34-83", "glibc"),
            p("glibc-langpack-en", "2.34-83", "glibc"),
        ];
        let rocky = System::of("rocky", "9.4").unwrap();
        let got = find(&rocky, "", &all, &mut list).unwrap();
        assert_eq!(
            lines(&got),
            [
                "glibc 2.34-83 CVE-2024-0001 2.34-100",
                "glibc 2.34-83 CVE-2024-0002 2.34-100"
            ]
        );
        // Of the third nobody says anything, but what it was built from.
        let all = ["glibc", "glibc-common", "glibc-langpack-en"];
        assert_eq!(got.groups[0].packages, all);
    }

    #[test]
    fn what_is_too_much_is_counted() {
        let many = MAX_MATCHES as u32 + 10;
        let rows = Rows::new((0..many).map(|i| (Cve::of(i), None))).unwrap();
        let mut w = Writer::default();
        w.add(b"a", &rows.encode()).unwrap();
        w.add(b"b", &rows.encode()).unwrap();
        let mut list = Table::open(Cursor::new(w.finish().unwrap())).unwrap();
        let all = [p("a", "1", ""), p("b", "1", "")];
        let got = find(&debian(), "", &all, &mut list).unwrap();
        assert_eq!(got.matches.len(), MAX_MATCHES);
        assert_eq!(got.left_out, 10 + many as usize);
        assert_eq!(got.groups.len(), 1);
    }
}
