// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Makes lists of a few records as they are published, and reads them as a
//! hub does.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::fs::File;
use std::path::Path;
use std::process::{Command, Output};

use wardeon_update::testing::Dir;
use wardeon_vuln::{ABOUT, About, INDEX, Index, Installed, Known, Level, System, Table, find};

#[path = "../src/zip.rs"]
#[allow(dead_code)]
mod zip;

const EXPLOITED: &str = r#"{"vulnerabilities": [
    {"cveID": "CVE-2024-0001", "knownRansomwareCampaignUse": "Known"},
    {"cveID": "CVE-2024-9999", "knownRansomwareCampaignUse": "Unknown"}]}"#;
const LIKELY: &str = "#model_version:v1\ncve,epss,percentile\nCVE-2024-0001,0.5,0.9\n";

/// A record of `id` about `cves` in `rows`: of which system, which package
/// and since when it is gone. `more` goes in as it is.
fn record(id: &str, cves: &[&str], rows: &[(&str, &str, &str)], more: &str) -> (String, String) {
    let quoted: Vec<_> = cves.iter().map(|c| format!("\"{c}\"")).collect();
    let row = |(system, package, fixed): &(&str, &str, &str)| {
        let fixed = match *fixed {
            "" => String::new(),
            f => format!(r#", {{"fixed": "{f}"}}"#),
        };
        format!(
            r#"{{"package": {{"name": "{package}", "ecosystem": "{system}", "purl": "x"}},
                "ranges": [{{"type": "ECOSYSTEM", "events": [{{"introduced": "0"}}{fixed}]}}]}}"#
        )
    };
    let rows: Vec<_> = rows.iter().map(row).collect();
    let text = format!(
        r#"{{"schema_version": "1.7.3", "id": "{id}", "published": "2024-03-29T17:15:21.150Z",
            "upstream": [{}], "affected": [{}]{more}}}"#,
        quoted.join(", "),
        rows.join(", ")
    );
    (format!("{id}.json"), text)
}

/// Enough of `system` for it to have a list.
fn enough(id: &str, system: &str) -> (String, String) {
    let names: Vec<_> = (0..500).map(|i| format!("filler-{i}")).collect();
    let rows: Vec<_> = names.iter().map(|n| (system, n.as_str(), "1")).collect();
    record(id, &["CVE-2024-7777"], &rows, "")
}

fn make(files: &[(String, String)], dir: &Path) -> Output {
    let files: Vec<_> = files
        .iter()
        .map(|(n, t)| (n.as_str(), t.as_str()))
        .collect();
    std::fs::write(dir.join("a.zip"), zip::testing::zip(&files, true)).unwrap();
    std::fs::write(dir.join("known_exploited_vulnerabilities.json"), EXPLOITED).unwrap();
    std::fs::write(dir.join("epss.csv"), LIKELY).unwrap();
    run(dir)
}

fn run(dir: &Path) -> Output {
    let mut tool = Command::new(env!("CARGO_BIN_EXE_wardeon-vuln-list"));
    tool.arg("make").arg(dir).arg(dir.join("out"));
    tool.output().unwrap()
}

/// What was made.
struct Made<'d>(&'d Path, Index);

impl Made<'_> {
    fn read(dir: &Path) -> Made<'_> {
        let text = std::fs::read(dir.join("out").join(INDEX)).unwrap();
        Made(dir, Index::parse(&text).unwrap())
    }

    fn open(&self, name: &str) -> Table<File> {
        let file = self.1.list(name).unwrap();
        let path = self.0.join("out").join(&file.name);
        assert!(file.is(&std::fs::read(&path).unwrap()));
        Table::open(File::open(path).unwrap()).unwrap()
    }

    /// What `packages` have on a host, as lines.
    fn has(&self, id: &str, version: &str, packages: &[(&str, &str)]) -> Vec<String> {
        let system = System::of(id, version).unwrap();
        let packages: Vec<_> = packages
            .iter()
            .map(|(n, v)| Installed {
                name: n,
                version: v,
                ..Installed::default()
            })
            .collect();
        let got = find(&system, "", &packages, &mut self.open(&system.name)).unwrap();
        let line = |m: &wardeon_vuln::Match| {
            let g = &got.groups[m.group];
            let fix = m.fix.map(|f| &g.fixes[f]);
            let version = fix.map_or("-", |f| &f.version);
            let paid = if fix.is_some_and(|f| f.paid) {
                " paid"
            } else {
                ""
            };
            format!("{} {} {version}{paid}", g.name, m.cve)
        };
        got.matches.iter().map(line).collect()
    }
}

#[test]
fn what_is_published_is_what_a_host_is_told() {
    let (deb, pro) = ("Ubuntu:24.04:LTS", "Ubuntu:Pro:24.04:LTS");
    let alma = "AlmaLinux:9";
    let files = [
        enough("UBUNTU-CVE-2024-7777", deb),
        enough("ALSA-2024:7777", alma),
        record(
            "UBUNTU-CVE-2024-0001",
            &["CVE-2024-0001"],
            &[
                (deb, "curl", ""),
                (pro, "curl", "8.5+esm1"),
                (deb, "wget", "2"),
            ],
            r#", "details": "A flaw.", "severity": [
                {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
                {"type": "Ubuntu", "score": "low"}]"#,
        ),
        record(
            "UBUNTU-CVE-2024-0002",
            &["CVE-2024-0002"],
            &[(deb, "curl", "8.5-2"), (pro, "curl", "8.5+esm1")],
            r#", "severity": [{"type": "Ubuntu", "score": "negligible"}, {"score": "x"}]"#,
        ),
        record(
            "UBUNTU-CVE-2024-0003",
            &["CVE-2024-0003"],
            &[(deb, "curl", "9")],
            r#", "withdrawn": "2025-07-18T16:56:17Z""#,
        ),
        // News of what the records above say already.
        record("USN-1-1", &["CVE-2024-0004"], &[(deb, "curl", "9")], ""),
        record("GHSA-1", &["CVE-2024-0005"], &[("npm", "curl", "9")], ""),
        record(
            "ALSA-2024:0001",
            &["CVE-2024-0006", "CVE-2024-0007"],
            &[
                (alma, "curl", "7.76.1-29.el9_4"),
                (alma, "curl-debuginfo", "7.76.1-29.el9_4"),
                (alma, "php", "8.2.1-1.module_el9.4.0"),
            ],
            r#", "summary": "Important: php:8.2 security update", "details":
                "Security Fix(es):\n\n  * curl: a thing (CVE-2024-0006)\n  * other (CVE-2024-0009)",
                "severity": [{"type": "CVSS_V3",
                "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]"#,
        ),
        record(
            "ALSA-2024:0002",
            &["CVE-2024-0006"],
            &[(alma, "curl", "0:7.76.1-31.el9_5")],
            r#", "summary": "Moderate: curl security update""#,
        ),
    ];
    let dir = Dir::new();
    let out = make(&files, dir.path());
    assert!(out.status.success(), "{out:?}");
    let made = Made::read(dir.path());
    let names: Vec<_> = made.1.lists.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(names, [ABOUT, "almalinux-9", "ubuntu-24.04"]);

    assert_eq!(
        made.has("ubuntu", "24.04", &[("curl", "8.5-1"), ("wget", "2")]),
        [
            "curl CVE-2024-0001 8.5+esm1 paid",
            "curl CVE-2024-0002 8.5-2"
        ]
    );
    assert_eq!(
        made.has("almalinux", "9.5", &[("curl", "7.76.1-30.el9_5")]),
        ["curl CVE-2024-0006 7.76.1-31.el9_5"]
    );
    let old = [
        ("curl", "7.76.1-28.el9_4"),
        ("php", "8.2.0-1.module_el9.4.0"),
    ];
    assert_eq!(
        made.has("almalinux", "9.4", &old),
        [
            "curl CVE-2024-0006 7.76.1-29.el9_4",
            "curl CVE-2024-0007 7.76.1-29.el9_4",
            "php CVE-2024-0006 8.2.1-1.module_el9.4.0",
            "php CVE-2024-0007 8.2.1-1.module_el9.4.0",
        ]
    );

    let mut known = Known::new(made.open(ABOUT));
    let mut about = |name: &str| {
        let cve = name.parse().unwrap();
        let text = known.text(cve).unwrap().map(str::to_owned);
        let rated = known.rated(cve).unwrap();
        rated.zip(text).map(|(a, text)| About { text, ..a })
    };
    let published = 19_811;
    assert_eq!(
        about("CVE-2024-0001"),
        Some(About {
            score: 98,
            level: Level::Critical,
            exploited: true,
            ransom: true,
            likely: 5_000,
            published,
            text: "A flaw.".into(),
        })
    );
    let low = about("CVE-2024-0002").unwrap();
    assert_eq!((low.score, low.level), (0, Level::Low));
    // The score of an advisory is that of the worst of two, and the least
    // that is said of one is what it is.
    let six = about("CVE-2024-0006").unwrap();
    assert_eq!((six.score, six.level), (0, Level::Medium));
    assert_eq!(six.text, "curl: a thing");
    assert_eq!(about("CVE-2024-0007").unwrap().level, Level::High);
    for none in [
        "CVE-2024-0003",
        "CVE-2024-0004",
        "CVE-2024-0005",
        "CVE-2024-0009",
    ] {
        assert_eq!(about(none), None, "{none}");
    }
}

#[test]
fn nothing_is_made_of_half_of_it() {
    let dir = Dir::new();
    let files = [enough("UBUNTU-CVE-2024-7777", "Ubuntu:24.04:LTS")];
    assert!(make(&files, dir.path()).status.success());
    let out = dir.path().join("out");
    for file in ["known_exploited_vulnerabilities.json", "epss.csv", "a.zip"] {
        make(&files, dir.path());
        std::fs::remove_dir_all(&out).unwrap();
        std::fs::remove_file(dir.path().join(file)).unwrap();
        assert!(!run(dir.path()).status.success() && !out.exists(), "{file}");
    }
    // What its publisher no longer looks after has no list.
    let few = [
        enough("UBUNTU-CVE-2024-7777", "Ubuntu:24.04:LTS"),
        record(
            "UBUNTU-CVE-2024-0001",
            &["CVE-2024-0001"],
            &[("Ubuntu:25.04", "curl", "9")],
            "",
        ),
        ("broken.json".into(), r#"{"id": "#.into()),
    ];
    let made = make(&few, dir.path());
    assert!(made.status.success());
    assert!(String::from_utf8_lossy(&made.stderr).contains("broken.json"));
    assert_eq!(Made::read(dir.path()).1.list("ubuntu-25.04"), None);

    let many: Vec<_> = (0..200)
        .map(|i| (format!("{i}.json"), "nothing".to_owned()))
        .collect();
    assert!(!make(&many, dir.path()).status.success());
}
