// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What containers write, from the files Docker keeps it in.
//!
//! Each container has a folder of its own with what it is like and its
//! log: an object on each line with what was written, where to and when. The
//! files are followed as any other, so nothing has to be asked of Docker and
//! nothing is lost while the agent is not running.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use wardeon_core::json::{self, Spare, Value};
use wardeon_core::{Event, ecs, source, time};

/// The most containers whose logs are followed at once. Each costs a buffer.
pub const MAX_CONTAINERS: usize = 128;
/// The most names one may ask for.
const MAX_NAMES: usize = 256;
/// What a container is like, with its labels.
const MAX_CONFIG_BYTES: u64 = 4 * 1024 * 1024;
/// The most characters of its name or its image.
const MAX_NAME_CHARS: usize = 500;
/// For how long after it was made a container may still get its real name.
const NAMING: Duration = Duration::from_secs(60);
/// How long ago something has to be written until its time says whether it was
/// written again. Two changes that follow each other at once get the same.
const SETTLING: Duration = Duration::from_secs(2);

/// Whether nothing more can be written at `time`, which is that of a file.
pub(crate) fn is_past(time: SystemTime) -> bool {
    time.elapsed().is_ok_and(|a| a > SETTLING)
}

/// The room for a line of `max_line` bytes as Docker writes it: with a
/// backslash before every other byte, and what stands around it. One that
/// needs more is cut.
#[must_use]
pub fn room(max_line: usize) -> usize {
    max_line.saturating_mul(3) / 2 + 512
}

/// The containers whose logs are wanted, by name. `*` in one is any text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Names(Vec<String>);

impl Names {
    /// Reads `off`, `on` for all, or names with commas between them.
    ///
    /// # Errors
    /// If that makes no sense.
    pub fn read(setting: Option<&str>) -> Result<Option<Names>, String> {
        let all = match setting.map(str::trim) {
            None | Some("" | "off") => return Ok(None),
            Some("on") => vec!["*".to_owned()],
            Some(list) => {
                let parts = list.split(',').map(str::trim).filter(|n| !n.is_empty());
                parts.map(str::to_owned).collect()
            }
        };
        let plain = |c: char| c.is_ascii_alphanumeric() || "*_.-".contains(c);
        if let Some(n) = all.iter().find(|n| !n.chars().all(plain)) {
            return Err(format!(
                "must be on, off or names of containers with commas, got {n:?}"
            ));
        }
        if all.is_empty() || all.len() > MAX_NAMES {
            return Err(format!("1 to {MAX_NAMES} names, got {}", all.len()));
        }
        Ok(Some(Names(all)))
    }

    /// Whether the log of the container `name` is wanted.
    #[must_use]
    pub fn want(&self, name: &str) -> bool {
        self.0.iter().any(|n| like(n, name))
    }
}

/// Whether `text` is as `pattern` says.
fn like(pattern: &str, text: &str) -> bool {
    let Some((first, rest)) = pattern.split_once('*') else {
        return pattern == text;
    };
    let Some(mut text) = text.strip_prefix(first) else {
        return false;
    };
    let (middle, last) = rest.rsplit_once('*').unwrap_or(("", rest));
    for part in middle.split('*') {
        let Some(at) = text.find(part) else {
            return false;
        };
        text = text.get(at + part.len()..).unwrap_or("");
    }
    text.ends_with(last)
}

/// A container whose log is followed.
#[derive(Debug, Default)]
pub struct Container {
    id: String,
    name: String,
    image: String,
    /// When what it is like was written.
    written: Option<SystemTime>,
    /// Whether that was long enough ago to go by it.
    past: bool,
    /// What it writes is in pieces of 16 KiB, and the first was told: of its
    /// output, and of its errors.
    inside: [bool; 2],
    spare: Spare,
    said: String,
    half: String,
}

impl Container {
    /// Reads what the container in `folder` is like again, if that was written
    /// since. Says whether anything is known of it.
    fn look(&mut self, folder: &Path) -> bool {
        let file = folder.join("config.v2.json");
        let Ok(written) = std::fs::metadata(&file).and_then(|m| {
            if m.len() > MAX_CONFIG_BYTES {
                return Err(ErrorKind::FileTooLarge.into());
            }
            m.modified()
        }) else {
            return self.written.is_some();
        };
        if self.past && self.written == Some(written) {
            return true;
        }
        let past = is_past(written);
        let Ok(text) = std::fs::read_to_string(&file) else {
            return self.written.is_some();
        };
        let (mut name, mut image) = (String::new(), String::new());
        let whole = json::object(&text, false, &mut self.spare, |member, value| {
            let to = match member {
                "Name" => &mut name,
                "Config.Image" => &mut image,
                _ => return,
            };
            if let Value::Text(t) = value {
                to.extend(t.chars().take(MAX_NAME_CHARS));
            }
        });
        if whole.is_err() || name.is_empty() {
            return self.written.is_some();
        }
        name.trim_start_matches('/').clone_into(&mut self.name);
        self.image = image;
        self.written = Some(written);
        self.past = past;
        true
    }

    /// What it is called.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Fills `event` from one line of its log, which may be cut. `false` if
    /// there is nothing in it to tell.
    pub fn line(&mut self, event: &mut Event, host: &str, line: &[u8], cut: bool) -> bool {
        let mut at = None;
        let mut errors = false;
        self.said.clear();
        let said = &mut self.said;
        let text = std::str::from_utf8(line);
        // Docker writes nothing but UTF-8. A line may be cut within a letter.
        let text = match text {
            Ok(t) => t,
            Err(e) => line
                .get(..e.valid_up_to())
                .and_then(|l| std::str::from_utf8(l).ok())
                .unwrap_or(""),
        };
        let whole = json::object(text, true, &mut self.spare, |name, value| {
            if let Value::Text(t) = value {
                match name {
                    "log" => t.clone_into(said),
                    "stream" => errors = t == "stderr",
                    "time" => at = time::parse(t),
                    _ => {}
                }
            }
        });
        let broken = whole.is_err();
        if broken && said.is_empty() {
            rest(text, &mut self.half, said);
        }
        let ends = said.ends_with('\n');
        let [output, other] = &mut self.inside;
        let inside = if errors { other } else { output };
        // Of a line that is cut nobody knows whether it ends here; most do.
        let goes_on = std::mem::replace(inside, !ends && !broken);
        let said = said.trim_end_matches(['\n', '\r']);
        if goes_on || said.trim_start().is_empty() {
            return false;
        }
        event.reset(
            at.unwrap_or_else(crate::line::now_nanos),
            source::allowed(&self.name),
        );
        event.set_message(said);
        if cut || broken || !ends {
            event.add_lost(1);
        }
        event.push_field(ecs::CONTAINER_NAME, &self.name);
        event.push_field(ecs::CONTAINER_ID, &self.id);
        event.push_field(ecs::CONTAINER_IMAGE, &self.image);
        if errors {
            event.push_field("stream", "stderr");
        }
        event.push_field(ecs::HOST_NAME, host);
        true
    }
}

/// What is there of `log` in a line that has no end.
fn rest(text: &str, half: &mut String, into: &mut String) {
    let Some(text) = text.strip_prefix(r#"{"log":"#) else {
        return;
    };
    // Without what it ends with, if that is half of something: `\`, `\u00`.
    let (b, mut at) = (text.as_bytes(), 0);
    while let Some(next) = b.iter().skip(at).position(|b| *b == b'\\') {
        let long = if b.get(at + next + 1) == Some(&b'u') {
            6
        } else {
            2
        };
        if at + next + long > b.len() {
            at += next;
            break;
        }
        at += next + long;
    }
    let half_of = b.get(at) == Some(&b'\\');
    let text = text.get(..at).filter(|_| half_of).unwrap_or(text);
    half.clear();
    half.push_str(text);
    half.push('"');
    let _ = json::string(half, into);
}

/// What changed since the last look.
#[derive(Debug)]
pub enum News {
    /// There is a container whose log is to be followed, which is at this path.
    Began(PathBuf, Box<Container>),
    /// The one with this log is gone.
    Ended(PathBuf),
}

/// The folder with all containers.
#[derive(Debug)]
pub struct Folder {
    root: PathBuf,
    names: Names,
    /// The ones that are followed, by their logs.
    followed: Vec<PathBuf>,
    /// When something in the folder came or went, as far as that is settled.
    settled: Option<SystemTime>,
    /// There are more than are followed.
    pub full: bool,
}

impl Folder {
    /// The containers in `root` that are called as in `names`.
    #[must_use]
    pub fn new(root: PathBuf, names: Names) -> Folder {
        Folder {
            root,
            names,
            followed: Vec::new(),
            settled: None,
            full: false,
        }
    }

    /// Looks what containers there are. That is one question to the system
    /// unless one came or went.
    pub fn look(&mut self, mut tell: impl FnMut(News)) {
        let now = std::fs::metadata(&self.root).and_then(|m| m.modified());
        let now = match now {
            Ok(now) => now,
            Err(e) => {
                self.settled = None;
                // No Docker, or none any more.
                if e.kind() == ErrorKind::NotFound {
                    self.followed.drain(..).for_each(|f| tell(News::Ended(f)));
                }
                return;
            }
        };
        if self.settled == Some(now) {
            return;
        }
        self.followed.retain(|log| {
            let there = log.parent().is_some_and(|f| f.try_exists().unwrap_or(true));
            if !there {
                tell(News::Ended(log.clone()));
            }
            there
        });
        self.full = false;
        let mut settled = is_past(now);
        let Ok(all) = std::fs::read_dir(&self.root) else {
            return;
        };
        for one in all.flatten() {
            let id = one.file_name();
            let Some(id) = id.to_str().filter(|i| is_id(i)) else {
                continue;
            };
            let folder = one.path();
            let log = folder.join(format!("{id}-json.log"));
            if self.followed.contains(&log) {
                continue;
            }
            let mut c = Box::new(Container {
                id: id.to_owned(),
                ..Container::default()
            });
            if !c.look(&folder) {
                // It is being made. The folder above will not change again.
                settled = false;
                continue;
            }
            if !self.names.want(c.name()) {
                let age = c.written.and_then(|t| t.elapsed().ok());
                settled &= age.is_some_and(|a| a > NAMING);
                continue;
            }
            if self.followed.len() >= MAX_CONTAINERS {
                self.full = true;
                continue;
            }
            self.followed.push(log.clone());
            tell(News::Began(log, c));
        }
        self.settled = settled.then_some(now);
    }

    /// Looks whether the container with this log is called something else now.
    /// Whoever replaces one may give it its name last.
    pub fn refresh(&self, log: &Path, container: &mut Container) {
        if let Some(folder) = log.parent() {
            container.look(folder);
        }
    }
}

fn is_id(name: &str) -> bool {
    name.len() == 64 && name.bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use wardeon_core::Limits;

    fn names(setting: &str) -> Names {
        Names::read(Some(setting)).unwrap().unwrap()
    }

    #[test]
    fn containers_are_chosen_by_name() {
        for none in [None, Some("off"), Some(" ")] {
            assert_eq!(Names::read(none), Ok(None));
        }
        for bad in [",", "shop db", "a/b"] {
            assert!(Names::read(Some(bad)).is_err(), "{bad}");
        }
        assert!(names("on").want("anything"));
        let some = names("shop, web-*, *-db, a*b*c*d");
        for (name, want) in [
            ("shop", true),
            ("shop2", false),
            ("web-", true),
            ("web-1", true),
            ("my-web-1", false),
            ("my-db", true),
            ("my-db2", false),
            ("a1b2c3d", true),
            ("abcd", true),
            ("acbd", false),
            ("", false),
        ] {
            assert_eq!(some.want(name), want, "{name}");
        }
        assert!(!names("aa*a").want("aa"), "no letter counts twice");
    }

    fn container() -> Container {
        Container {
            id: "7db2".into(),
            name: "shop".into(),
            image: "shop:4".into(),
            ..Container::default()
        }
    }

    /// What is told of `lines`: each message and how much it lost.
    fn told(c: &mut Container, lines: &[(&str, bool)]) -> Vec<(String, u32)> {
        let mut e = Event::new(0, "", Limits::DEFAULT);
        let mut all = Vec::new();
        for (l, cut) in lines {
            if c.line(&mut e, "web-01", l.as_bytes(), *cut) {
                all.push((e.message().to_owned(), e.lost()));
            }
        }
        all
    }

    #[test]
    fn a_line_is_told_as_the_container_wrote_it() {
        let mut c = container();
        let mut e = Event::new(0, "", Limits::DEFAULT);
        let line = r#"{"log":"GET \"/\" \u003cb\u003e\r\n","stream":"stderr","time":"2027-01-02T07:30:00.5Z"}"#;
        assert!(c.line(&mut e, "web-01", line.as_bytes(), false));
        assert_eq!((e.message(), e.source()), (r#"GET "/" <b>"#, "shop"));
        assert_eq!(e.time_unix_nanos(), 1_798_875_000_500_000_000);
        let fields: Vec<_> = e.fields().collect();
        let want = [
            ("container.name", "shop"),
            ("container.id", "7db2"),
            ("container.image.name", "shop:4"),
            ("stream", "stderr"),
            ("host.name", "web-01"),
        ];
        assert_eq!((fields.as_slice(), e.lost()), (&want[..], 0));
        // Nothing is said by an empty line, or one that is none.
        for l in [r#"{"log":"\n","stream":"stdout"}"#, "", "{}", "\u{1}"] {
            assert!(!c.line(&mut e, "web-01", l.as_bytes(), false), "{l}");
        }
        // Whoever names a container is not Wardeon.
        c.name = "wardeon.hub".into();
        assert!(c.line(&mut e, "web-01", line.as_bytes(), false));
        assert_eq!(e.source(), source::FORGED);
    }

    /// Docker writes a long line in pieces.
    #[test]
    fn of_a_line_in_pieces_the_first_is_told() {
        let out = |t: &str| format!(r#"{{"log":"{t}","stream":"stdout","time":"x"}}"#);
        let err = |t: &str| format!(r#"{{"log":"{t}","stream":"stderr","time":"x"}}"#);
        let lines = [
            out("begins"),
            err("an error\\n"),
            out(" goes on"),
            out(" ends\\n"),
            out("the next\\n"),
        ];
        let lines: Vec<_> = lines.iter().map(|l| (l.as_str(), false)).collect();
        let want = [("begins", 1), ("an error", 0), ("the next", 0)];
        assert_eq!(
            told(&mut container(), &lines),
            want.map(|(t, n)| (t.to_owned(), n))
        );
    }

    #[test]
    fn of_a_line_that_is_cut_what_is_there_is_told() {
        let line = r#"{"log":"a\tb \u00e9\\ é and so on"#;
        for end in 0..line.len() {
            let Some(cut) = line.get(..end) else {
                // Within a letter.
                let mut e = Event::new(0, "", Limits::DEFAULT);
                let bytes = line.as_bytes().get(..end).unwrap();
                assert!(container().line(&mut e, "h", bytes, true));
                assert_eq!(e.message(), "a\tb é\\ ");
                continue;
            };
            for (t, lost) in told(&mut container(), &[(cut, true)]) {
                let whole = "a\tb é\\ é and so on";
                assert!(whole.starts_with(&t), "{t:?}");
                assert!(lost > 0);
            }
        }
        let next = r#"{"log":"next\n","stream":"stdout"}"#;
        let got = told(&mut container(), &[(line, true), (next, false)]);
        let want = ["a\tb é\\ é and so on", "next"];
        assert!(got.iter().map(|(t, _)| t).eq(want), "{got:?}");
        assert!(room(16 * 1024) > 16 * 1024 + 200);
    }

    struct Dir(PathBuf);
    impl Dir {
        fn new(name: &str) -> Dir {
            let at = std::env::temp_dir();
            let at = at.join(format!("wardeon-boxes-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&at);
            std::fs::create_dir_all(&at).unwrap();
            Dir(at)
        }

        /// The folder of container `n`.
        fn of(&self, n: usize) -> PathBuf {
            self.0.join(format!("{n:064x}"))
        }

        fn named(&self, n: usize, name: &str) {
            let config = format!(
                r#"{{"ID":"x","Name":"/{name}","Config":{{"Image":"i","Labels":{{"Name":"no"}}}}}}"#
            );
            std::fs::create_dir_all(self.of(n)).unwrap();
            std::fs::write(self.of(n).join("config.v2.json"), config).unwrap();
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// What a look finds, each as `+name` or `-`.
    fn looked(f: &mut Folder) -> Vec<String> {
        let mut all = Vec::new();
        f.look(|n| {
            all.push(match n {
                News::Began(_, c) => format!("+{}", c.name()),
                News::Ended(_) => "-".into(),
            });
        });
        all.sort();
        all
    }

    #[test]
    fn containers_are_found_as_they_come_and_go() {
        let d = Dir::new("come");
        let mut f = Folder::new(d.0.clone(), names("shop*"));
        assert!(looked(&mut f).is_empty());
        d.named(1, "shop");
        d.named(2, "db");
        // That one has its name for good.
        let old = SystemTime::now() - 2 * NAMING;
        let config = std::fs::File::options()
            .write(true)
            .open(d.of(2).join("config.v2.json"));
        config.unwrap().set_modified(old).unwrap();
        std::fs::create_dir_all(d.0.join("not-one")).unwrap();
        assert_eq!(looked(&mut f), ["+shop"]);
        assert!(looked(&mut f).is_empty());
        // One is made before anybody knows what it is.
        std::fs::create_dir_all(d.of(3)).unwrap();
        assert!(looked(&mut f).is_empty());
        d.named(3, "x_shop");
        assert!(looked(&mut f).is_empty());
        // Compose gives the name last.
        d.named(3, "shop-3");
        assert_eq!(looked(&mut f), ["+shop-3"]);
        std::fs::remove_dir_all(d.of(1)).unwrap();
        assert_eq!(looked(&mut f), ["-"]);
        std::fs::remove_dir_all(&d.0).unwrap();
        assert_eq!(looked(&mut f), ["-"]);
        assert!(looked(&mut f).is_empty());
    }

    /// The time of a folder or a file is that of the last tick of a clock, so
    /// what follows at once does not change it.
    #[cfg(unix)]
    #[test]
    fn what_comes_within_one_tick_of_the_clock_is_found() {
        let d = Dir::new("tick");
        let mut f = Folder::new(d.0.clone(), names("on"));
        let tick = SystemTime::now();
        let at = |path: &Path| {
            let file = std::fs::File::open(path);
            file.unwrap().set_modified(tick).unwrap();
        };
        at(&d.0);
        assert!(looked(&mut f).is_empty());
        d.named(1, "front");
        at(&d.of(1).join("config.v2.json"));
        at(&d.0);
        let mut found = None;
        f.look(|n| {
            if let News::Began(log, c) = n {
                found = Some((log, c));
            }
        });
        let (log, mut c) = found.unwrap();
        assert_eq!(c.name(), "front");
        d.named(1, "back");
        at(&d.of(1).join("config.v2.json"));
        f.refresh(&log, &mut c);
        assert_eq!(c.name(), "back");
    }

    #[test]
    fn a_container_that_is_renamed_has_its_new_name() {
        let d = Dir::new("renamed");
        d.named(1, "front");
        let mut f = Folder::new(d.0.clone(), names("on"));
        let mut found = None;
        f.look(|n| {
            if let News::Began(log, c) = n {
                found = Some((log, c));
            }
        });
        let (log, mut c) = found.unwrap();
        assert_eq!((c.name(), c.image.as_str()), ("front", "i"));
        std::thread::sleep(Duration::from_millis(20));
        d.named(1, "back");
        f.refresh(&log, &mut c);
        assert_eq!(c.name(), "back");
        // Half a file is no news.
        std::thread::sleep(Duration::from_millis(20));
        std::fs::write(d.of(1).join("config.v2.json"), r#"{"Name":"/b"#).unwrap();
        f.refresh(&log, &mut c);
        assert_eq!(c.name(), "back");
    }

    #[test]
    fn only_so_many_are_followed() {
        let d = Dir::new("many");
        for i in 0..MAX_CONTAINERS + 1 {
            d.named(i, "c");
        }
        let mut f = Folder::new(d.0.clone(), names("on"));
        assert_eq!(looked(&mut f).len(), MAX_CONTAINERS);
        assert!(f.full);
        for i in 0..MAX_CONTAINERS + 1 {
            std::fs::remove_dir_all(d.of(i)).unwrap();
        }
        assert_eq!(looked(&mut f).len(), MAX_CONTAINERS);
        assert!(!f.full);
    }
}
