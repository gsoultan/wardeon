// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What is installed on this host: programs, those of one person too, apps
//! from the Store, and updates of Windows. All of it is in the registry, where
//! each key says when it was changed.

use std::hash::{DefaultHasher, Hash as _, Hasher as _};
use std::io;
use std::path::PathBuf;

use kinetio_http::protobuf::Message;
use wardeon_core::time;
use wardeon_windows::account::Sid;
use wardeon_windows::nanos;
use wardeon_windows::registry::{self, Key, Room};

use super::PACKAGES;
use super::accounts::PEOPLE;
use super::body::Body;
use super::names::Names;
use crate::{os, say};

const MAX_PACKAGES: usize = 10_000;
/// The most people whose programs are looked for.
const MAX_PEOPLE: usize = 1_000;
/// The most programs of one of them, who can write what they like there.
const MAX_THEIRS: usize = 500;
/// The most bytes of one text, which is what the hub keeps of it.
const MAX_TEXT: usize = 256;
/// The most keys looked through for updates. A server that is ten years old
/// has twenty thousand.
const MAX_UPDATES: usize = 100_000;

/// What is for 64 bits has one of these. The other one is for 32.
const WIDE: &str = if cfg!(target_arch = "x86_64") {
    "x86_64"
} else {
    ""
};
const NARROW: &str = "x86";

/// Where most programs say that they are there.
#[cfg(test)]
pub const UNINSTALL: &str = PROGRAMS[0].0;

/// Where programs say that they are there, and for which processor.
const PROGRAMS: [(&str, &str); 2] = [
    (r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", WIDE),
    (
        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
        NARROW,
    ),
];

/// Which apps somebody has, below the number of each.
const APPS: &str = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore";

/// The parts of Windows, and among them its updates.
const PARTS: &str =
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages";
/// The state of a part that is there. Others wait for a restart, or were
/// replaced by a later one.
const INSTALLED: u64 = 0x70;

/// How the numbers of people begin: of a computer or domain, and of Entra ID.
const PERSON: [&str; 2] = ["S-1-5-21-", "S-1-12-1-"];

const MICROSOFT: &str = "Microsoft Corporation";
/// How its apps are signed.
const MICROSOFTS: [&str; 2] = ["8wekyb3d8bbwe", "cw5n1h2txyewy"];

/// How often what is installed may be another thing than the last time before
/// it is told all the same.
const PATIENCE: u32 = 5;

/// Something that is installed.
#[derive(Message, Default, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Program {
    #[proto(1)]
    name: String,
    #[proto(2)]
    version: String,
    #[proto(3)]
    architecture: String,
    #[proto(4)]
    vendor: String,
    #[proto(5)]
    format: String,
    #[proto(6)]
    installed: i64,
}

impl Program {
    fn write(&self, user: &str, to: &mut Body) {
        to.item(PACKAGES, MAX_PACKAGES, |p| {
            p.text(1, self.name.as_bytes());
            p.text(2, self.version.as_bytes());
            p.text(3, self.architecture.as_bytes());
            p.text(4, self.vendor.as_bytes());
            p.text(6, self.format.as_bytes());
            p.number(7, u64::try_from(self.installed).unwrap_or(0));
            p.text(8, user.as_bytes());
        });
    }
}

/// Somebody with programs of their own.
#[derive(Message, Default, Debug)]
struct Person {
    /// The number, as the name of their key.
    #[proto(1)]
    id: String,
    /// Stands for what was in the registry.
    #[proto(2)]
    stamp: u64,
    #[proto(3)]
    programs: Vec<Program>,
}

/// What is kept of people who are not signed in. Their part of the registry is
/// a file that nobody else can open then.
#[derive(Message, Default, Debug)]
struct Kept {
    #[proto(1)]
    people: Vec<Person>,
}

/// What is known of it from one look to the next.
#[derive(Debug)]
pub struct Packages {
    saved: Option<PathBuf>,
    kept: Kept,
    /// Stands for what was told last.
    told: Option<u64>,
    /// And for what was seen last, how many times in a row it was another.
    seen: (u64, u32),
}

/// What there is in `key`, if it is there.
fn open(room: &mut Room, path: &str) -> io::Result<Option<Key>> {
    match room.open(path) {
        Ok(key) => Ok(Some(key)),
        Err(e) if registry::is_gone(&e) => Ok(None),
        Err(e) => Err(e),
    }
}

/// The names of the keys in `path` that are wanted, and when each of them was
/// changed.
fn keys(
    room: &mut Room,
    path: &str,
    most: usize,
    wanted: impl Fn(&str) -> bool,
) -> io::Result<Vec<(String, i64)>> {
    let mut all = Vec::new();
    let Some(key) = open(room, path)? else {
        return Ok(all);
    };
    let mut left = most;
    key.keys_changed(room, |name, at| {
        if wanted(name) {
            all.push((name.to_owned(), at));
        }
        left -= 1;
        left > 0
    })?;
    Ok(all)
}

fn is_person(id: &str) -> bool {
    PERSON.iter().any(|p| id.starts_with(p)) && !id.ends_with("_Classes")
}

/// Everybody who has signed in here and was not removed since.
fn people(room: &mut Room) -> io::Result<Vec<String>> {
    let all = keys(room, PEOPLE, MAX_PEOPLE, is_person)?;
    Ok(all.into_iter().map(|(id, _)| id).collect())
}

/// Puts what stands for the programs below `root` in `hasher`.
fn stamp(room: &mut Room, root: &str, most: usize, to: &mut DefaultHasher) -> io::Result<()> {
    for (path, _) in PROGRAMS {
        let path = format!(r"{root}\{path}");
        keys(room, &path, most, |_| true)?.hash(to);
    }
    Ok(())
}

/// What stands for the programs of the person `id`. None if they are not
/// signed in.
fn stamp_of(room: &mut Room, id: &str) -> io::Result<Option<u64>> {
    let root = format!(r"HKU\{id}");
    if open(room, &root)?.is_none() {
        return Ok(None);
    }
    let mut hasher = DefaultHasher::new();
    stamp(room, &root, MAX_THEIRS, &mut hasher)?;
    Ok(Some(hasher.finish()))
}

/// As much of `text` as is kept.
fn cut(text: &str) -> &str {
    let end = (0..=MAX_TEXT).rfind(|i| text.is_char_boundary(*i));
    text.get(..end.unwrap_or(0)).unwrap_or(text)
}

/// When something was installed that says `20240315`.
fn day(text: &str) -> Option<i64> {
    let (year, rest) = text.trim().split_at_checked(4)?;
    let (month, day) = rest.split_at_checked(2)?;
    time::parse(&format!("{year}-{month}-{day}T00:00:00Z"))
}

/// The programs that say below `root` that they are there.
fn programs(room: &mut Room, root: &str, most: usize) -> io::Result<Vec<Program>> {
    let mut all = Vec::new();
    for (path, architecture) in PROGRAMS {
        let path = format!(r"{root}\{path}");
        for (name, changed) in keys(room, &path, most, |_| true)? {
            // It may be gone by now.
            let Some(key) = open(room, &format!(r"{path}\{name}"))? else {
                continue;
            };
            let mut text = |name| {
                let text = key.text(room, name).unwrap_or_default();
                cut(text.trim()).to_owned()
            };
            let name = text("DisplayName");
            if name.is_empty() {
                // What is part of another one, and is not shown to anybody.
                continue;
            }
            let (version, vendor) = (text("DisplayVersion"), text("Publisher"));
            let installed = day(&text("InstallDate")).unwrap_or(changed);
            let is_msi = key.number(room, "WindowsInstaller") == Some(1);
            all.push(Program {
                name,
                version,
                architecture: architecture.to_owned(),
                vendor,
                format: if is_msi { "msi" } else { "exe" }.to_owned(),
                installed,
            });
        }
    }
    Ok(all)
}

fn architecture(windows: &str) -> &str {
    match windows {
        "amd64" | "x64" | "X64" => "x86_64",
        "arm64" | "Arm64" => "aarch64",
        "X86" | "wow64" => NARROW,
        "neutral" | "msil" => "",
        other => other,
    }
}

/// The app in `Microsoft.WindowsNotepad_11.2312.18.0_x64__8wekyb3d8bbwe`. What
/// only holds some apps together, or the pictures of one, is none.
fn app(full: &str, installed: i64) -> Option<Program> {
    let mut parts = full.split('_');
    let (name, version, processor) = (parts.next()?, parts.next()?, parts.next()?);
    let (resource, maker) = (parts.next()?, parts.next()?);
    if !resource.is_empty() || name.is_empty() || parts.next().is_some() {
        return None;
    }
    let is_microsoft = MICROSOFTS.contains(&maker);
    Some(Program {
        name: name.to_owned(),
        version: version.to_owned(),
        architecture: architecture(processor).to_owned(),
        vendor: if is_microsoft { MICROSOFT } else { maker }.to_owned(),
        format: "appx".to_owned(),
        installed,
    })
}

/// The apps that somebody has.
fn apps(room: &mut Room) -> io::Result<Vec<Program>> {
    let mut all: Vec<Program> = Vec::new();
    for (id, _) in keys(room, APPS, MAX_PEOPLE, is_person)? {
        for (full, at) in keys(room, &format!(r"{APPS}\{id}"), MAX_PACKAGES, |_| true)? {
            let Some(app) = app(&full, at) else { continue };
            let same = |a: &&mut Program| {
                (&a.name, &a.version, &a.architecture)
                    == (&app.name, &app.version, &app.architecture)
            };
            match all.iter_mut().find(same) {
                // It is there since the first of them has it.
                Some(a) => a.installed = a.installed.min(at),
                None => all.push(app),
            }
        }
    }
    Ok(all)
}

/// The update that is the part of Windows called
/// `Package_for_KB5034441~31bf3856ad364e35~amd64~~10.0.1.1`.
fn update(part: &str) -> Option<Program> {
    let mut parts = part.strip_prefix("Package_for_")?.split('~');
    let (name, processor) = (parts.next()?, parts.nth(1)?);
    let version = parts.nth(1)?;
    let kind = name.split('_').next()?;
    let name = match kind {
        // What they are called in the list of updates, but for the month.
        "RollupFix" => "Cumulative Update for Windows",
        "DotNetRollup" => "Cumulative Update for .NET Framework",
        "ServicingStack" => "Servicing Stack Update for Windows",
        kb if kb.starts_with("KB") => kb,
        _ => return None,
    };
    Some(Program {
        name: name.to_owned(),
        version: version.to_owned(),
        architecture: architecture(processor).to_owned(),
        vendor: MICROSOFT.to_owned(),
        format: "update".to_owned(),
        installed: 0,
    })
}

/// The updates of Windows.
fn updates(room: &mut Room) -> io::Result<Vec<Program>> {
    let mut all: Vec<Program> = Vec::new();
    for (part, _) in keys(room, PARTS, MAX_UPDATES, |p| update(p).is_some())? {
        let Some(key) = open(room, &format!(r"{PARTS}\{part}"))? else {
            continue;
        };
        let (Some(update), Some(INSTALLED)) = (update(&part), key.number(room, "CurrentState"))
        else {
            continue;
        };
        let [high, low] =
            ["InstallTimeHigh", "InstallTimeLow"].map(|n| key.number(room, n).unwrap_or(0));
        let at = (high << 32 | low).cast_signed();
        // One may have a part for each language.
        if !all
            .iter()
            .any(|a| (&a.name, &a.version) == (&update.name, &update.version))
        {
            all.push(Program {
                installed: if at == 0 { 0 } else { nanos(at) },
                ..update
            });
        }
    }
    Ok(all)
}

impl Packages {
    /// With what was kept in the file `saved`.
    pub fn new(saved: Option<PathBuf>) -> Packages {
        let kept = saved.as_deref().and_then(|p| std::fs::read(p).ok());
        let kept = kept.and_then(|b| Kept::decode(&b).ok());
        Packages {
            saved,
            kept: kept.unwrap_or_default(),
            told: None,
            seen: (0, 0),
        }
    }

    /// Looks at the programs of everybody who is signed in, if they are not
    /// what they were. Gives what stands for all that is installed.
    fn look(&mut self, room: &mut Room) -> io::Result<u64> {
        let all = people(room)?;
        let before = self.kept.people.len();
        self.kept.people.retain(|p| all.contains(&p.id));
        let mut changed = self.kept.people.len() != before;
        for id in all {
            let Some(stamp) = stamp_of(room, &id)? else {
                continue;
            };
            let known = self.kept.people.iter_mut().find(|p| p.id == id);
            if known.as_ref().is_some_and(|p| p.stamp == stamp) {
                continue;
            }
            let programs = programs(room, &format!(r"HKU\{id}"), MAX_THEIRS)?;
            changed = true;
            let person = Person {
                id,
                stamp,
                programs,
            };
            match known {
                Some(p) => *p = person,
                None => self.kept.people.push(person),
            }
        }
        if changed {
            self.save();
        }
        let mut hasher = DefaultHasher::new();
        for p in &self.kept.people {
            (&p.id, p.stamp).hash(&mut hasher);
        }
        stamp(room, "HKLM", MAX_PACKAGES, &mut hasher)?;
        for path in [APPS, PARTS] {
            // An app or an update that comes or goes changes the key it is in.
            if let Some(key) = open(room, path)? {
                key.changed()?.hash(&mut hasher);
            }
        }
        keys(room, APPS, MAX_PEOPLE, is_person)?.hash(&mut hasher);
        Ok(hasher.finish())
    }

    fn save(&self) {
        let Some(path) = self.saved.as_deref() else {
            return;
        };
        let from = path.with_extension("tmp");
        let done = std::fs::File::create(&from).and_then(|mut f| {
            io::Write::write_all(&mut f, &self.kept.encode_to_vec())?;
            os::replace(f, &from, path)
        });
        if let Err(e) = done {
            say!(
                "cannot save whose programs are whose in {}: {e}",
                path.display()
            );
        }
    }

    /// Whether what stands for all that is installed is still another thing
    /// than in the look before, and so is to be looked at once more. An
    /// installer takes the old version away before it brings the new one, and
    /// nobody wants to hear of that.
    fn is_busy(&mut self, now: u64) -> bool {
        let (seen, times) = self.seen;
        if now == seen || times >= PATIENCE {
            self.seen = (now, 0);
            return false;
        }
        self.seen = (now, times + 1);
        true
    }

    /// Writes all that is installed, unless that is as it was told the last
    /// time and it need not be told `again`. Says whether it did.
    ///
    /// # Errors
    /// If part of it could not be read. What was written is then not all.
    pub fn write(
        &mut self,
        names: &mut Names,
        again: bool,
        room: &mut Room,
        to: &mut Body,
    ) -> io::Result<bool> {
        let now = self.look(room)?;
        let busy = self.is_busy(now);
        if !again && (self.told == Some(now) || busy) {
            return Ok(false);
        }
        let mut all = programs(room, "HKLM", MAX_PACKAGES)?;
        all.append(&mut apps(room)?);
        all.append(&mut updates(room)?);
        all.sort_unstable();
        for p in &all {
            p.write("", to);
        }
        for person in &self.kept.people {
            if person.programs.is_empty() {
                continue;
            }
            let user = match person.id.parse::<Sid>() {
                Ok(sid) => names.of(&sid),
                Err(_) => person.id.clone(),
            };
            for p in &person.programs {
                p.write(&user, to);
            }
        }
        self.told = Some(now);
        Ok(true)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
pub mod tests {
    use super::*;

    /// Makes the file `path` as if the person `id` had had the program `name`
    /// when they signed out.
    pub fn save(path: &std::path::Path, id: &str, name: &str) {
        let programs = vec![Program {
            name: name.to_owned(),
            ..Program::default()
        }];
        let mut packages = Packages::new(Some(path.to_owned()));
        packages.kept.people = vec![Person {
            id: id.to_owned(),
            stamp: 1,
            programs,
        }];
        packages.save();
    }

    #[test]
    fn an_app_is_known_by_its_whole_name() {
        let of = |full| app(full, 7).map(|a| (a.name, a.version, a.architecture, a.vendor));
        let app = |n: &str, v: &str, a: &str, m: &str| {
            Some((n.to_owned(), v.to_owned(), a.to_owned(), m.to_owned()))
        };
        assert_eq!(
            of("Microsoft.WindowsNotepad_11.2312.18.0_x64__8wekyb3d8bbwe"),
            app(
                "Microsoft.WindowsNotepad",
                "11.2312.18.0",
                "x86_64",
                MICROSOFT
            )
        );
        assert_eq!(
            of("SpotifyAB.SpotifyMusic_1.2.3.4_neutral__zpdnekdrzrea0"),
            app("SpotifyAB.SpotifyMusic", "1.2.3.4", "", "zpdnekdrzrea0")
        );
        for none in [
            "Microsoft.WindowsNotepad_11.2312.18.0_neutral_~_8wekyb3d8bbwe",
            "Microsoft.WindowsNotepad_11.2312.18.0_neutral_split.scale-100_8wekyb3d8bbwe",
            "_1_x64__a",
            "x",
            "",
            "a_b_c__d_e",
        ] {
            assert_eq!(of(none), None, "{none}");
        }
    }

    #[test]
    fn an_update_is_known_by_its_part() {
        let of = |part| update(part).map(|u| (u.name, u.version, u.architecture));
        for (part, name, version) in [
            (
                "Package_for_KB5034441~31bf3856ad364e35~amd64~~10.0.1.1",
                "KB5034441",
                "10.0.1.1",
            ),
            (
                "Package_for_RollupFix~31bf3856ad364e35~amd64~~26100.2314.1.8",
                "Cumulative Update for Windows",
                "26100.2314.1.8",
            ),
            (
                "Package_for_DotNetRollup_481~31bf3856ad364e35~amd64~~10.0.9277.3",
                "Cumulative Update for .NET Framework",
                "10.0.9277.3",
            ),
        ] {
            let found = of(part).unwrap();
            assert_eq!((found.0.as_str(), found.1.as_str()), (name, version));
            assert_eq!(found.2, "x86_64");
        }
        for none in [
            "Microsoft-Windows-Client-Features-Package~31bf3856ad364e35~amd64~~10.0.26100.1",
            "Package_for_KB5034441",
            "Package_for_x~31bf3856ad364e35~amd64~~10.0.1.1",
            "Package_for_",
            "",
        ] {
            assert_eq!(of(none), None, "{none}");
        }
    }

    #[test]
    fn nobody_makes_the_agent_keep_more_than_a_name() {
        assert_eq!(cut("7-Zip"), "7-Zip");
        assert_eq!(cut(""), "");
        assert_eq!(cut(&"a".repeat(300)).len(), MAX_TEXT);
        // 3 bytes each, of which the last would be cut in two.
        assert_eq!(cut(&"€".repeat(300)).len(), MAX_TEXT - 1);
    }

    #[test]
    fn a_day_is_the_one_it_says() {
        assert_eq!(day("20240315"), Some(1_710_460_800_000_000_000));
        for none in ["", "2024", "2024031", "3/15/2024", "20241315", "ääää"] {
            assert_eq!(day(none), None, "{none}");
        }
    }
}
