// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The containers of Docker on this host, from the files it keeps of each.
//!
//! They say all that Docker itself would, so nobody has to ask it (ADR 0036).
//! What is in the environment of a container is not told: passwords are.

use std::hash::{DefaultHasher, Hash as _, Hasher as _};
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use wardeon_core::json::{self, Spare, Value};
use wardeon_core::time;

use super::body::Body;
use super::{CONTAINERS, command};
use crate::container_logs::is_past;
use crate::container_setup::{About, cut, small, texts};

/// The most containers of one host that are told of.
const MAX_CONTAINERS: usize = 1_000;
/// What Docker keeps of one, with its labels and its environment.
const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;
/// The most bytes of a name, an image and an account.
const MAX_TEXT: usize = 256;
/// The most bytes of the ports that are told of one.
const MAX_PORTS_BYTES: usize = 1024;

/// What a container is like and what its host is asked for.
const FILES: [&str; 2] = ["config.v2.json", "hostconfig.json"];

/// What one does, as in `ContainerState`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
enum State {
    /// It was made and never started.
    #[default]
    Made = 1,
    Running,
    Paused,
    /// It ended, and Docker starts it again.
    Restarting,
    Ended,
    /// Docker could not delete all of it.
    Dead,
}

/// What there is to say of one.
#[derive(Debug, Default)]
struct Container {
    name: String,
    image: String,
    user: String,
    command: Vec<u8>,
    state: State,
    made: i64,
    started: i64,
    ended: i64,
    exit_code: i32,
    ports: String,
    about: About,
}

/// The folder with all of them, and how it was the last time.
#[derive(Debug)]
pub struct Containers {
    folder: PathBuf,
    seen: Option<u64>,
}

impl Containers {
    /// The ones in `folder`.
    pub fn new(folder: PathBuf) -> Containers {
        Containers { folder, seen: None }
    }

    /// Writes them, unless nothing about them changed and they need not be
    /// written `again`. Says whether it did. A host without Docker has none.
    ///
    /// # Errors
    /// If it cannot be found out.
    pub fn write(&mut self, again: bool, to: &mut Body) -> io::Result<bool> {
        let mut all = self.ids()?;
        // So that the same ones are the same bytes.
        all.sort_unstable();
        let mut h = DefaultHasher::new();
        all.len().hash(&mut h);
        for id in all.iter().take(MAX_CONTAINERS) {
            id.hash(&mut h);
            for f in FILES {
                stamp(&self.folder.join(id).join(f)).hash(&mut h);
            }
        }
        let now = h.finish();
        if !again && self.seen == Some(now) {
            return Ok(false);
        }
        let volumes = self.folder.with_file_name("volumes");
        for (i, id) in all.iter().enumerate() {
            if i >= MAX_CONTAINERS {
                // It is only counted.
                to.item(CONTAINERS, 0, |_| {});
                continue;
            }
            match Container::read(&self.folder.join(id), &volumes) {
                Ok(Some(c)) => c.write(id, to),
                // It is being made or deleted, which changes its files.
                Ok(None) => {}
                Err(e) => return Err(e),
            }
        }
        self.seen = Some(now);
        Ok(true)
    }

    fn ids(&self) -> io::Result<Vec<String>> {
        let all = match std::fs::read_dir(&self.folder) {
            Ok(all) => all,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        let mut ids = Vec::new();
        for one in all {
            let name = one?.file_name().into_string().unwrap_or_default();
            if name.len() == 64 && name.bytes().all(|b| b.is_ascii_hexdigit()) {
                ids.push(name);
            }
        }
        Ok(ids)
    }
}

/// Tells one state of a file from the next. Two that follow each other at once
/// have the same time, so a young file is looked at once more when it is older.
fn stamp(path: &Path) -> Option<(SystemTime, u64, bool)> {
    let m = std::fs::metadata(path).ok()?;
    let at = m.modified().ok()?;
    Some((at, m.len(), is_past(at)))
}

/// `value` if it is a text, and else nothing.
fn text(value: Value<'_, '_>) -> String {
    match value {
        Value::Text(t) => cut(t, MAX_TEXT).to_owned(),
        _ => String::new(),
    }
}

/// When that was, and 0 for never, which Docker writes as the year 1.
fn when(value: Value<'_, '_>) -> i64 {
    match value {
        Value::Text(t) => time::parse(t).unwrap_or(0).max(0),
        _ => 0,
    }
}

impl Container {
    /// The one in `folder`. `None` if there is none.
    fn read(folder: &Path, volumes: &Path) -> io::Result<Option<Container>> {
        let file = |name| match small(&folder.join(name), MAX_FILE_BYTES) {
            Ok(text) => Ok(Some(text)),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            // What its maker may have caused. The others are told all the same.
            Err(e) if matches!(e.kind(), ErrorKind::FileTooLarge | ErrorKind::InvalidData) => {
                Ok(Some(String::new()))
            }
            Err(e) => Err(e),
        };
        let [own, host] = FILES;
        let (Some(own), Some(host)) = (file(own)?, file(host)?) else {
            return Ok(None);
        };
        Ok(Some(Container::of(&own, &host, volumes)))
    }

    /// The one of which its files say `own` and `host`, as far as they are
    /// whole.
    fn of(own: &str, host: &str, volumes: &Path) -> Container {
        let mut c = Container::default();
        let spare = &mut Spare::default();
        let (mut state, mut config, mut net) = (None, None, None);
        let (mut points, mut arguments) = (None, None);
        let (mut path, mut began) = (String::new(), false);
        let _ = json::object(own, true, spare, |name, value| match (name, value) {
            ("State", Value::Raw(v)) => state = Some(v),
            ("Config", Value::Raw(v)) => config = Some(v),
            ("NetworkSettings", Value::Raw(v)) => net = Some(v),
            ("MountPoints", Value::Raw(v)) => points = Some(v),
            ("Args", Value::Raw(v)) => arguments = Some(v),
            ("Path", Value::Text(t)) => t.clone_into(&mut path),
            ("Name", v) => c.name = text(v).trim_start_matches('/').to_owned(),
            ("Created", v) => c.made = when(v),
            ("HasBeenStartedBefore", Value::Bool(yes)) => began = yes,
            _ => {}
        });
        if let Some(config) = config {
            let [image, user] = texts(config, ["Image", "User"]);
            c.image = cut(&image, MAX_TEXT).to_owned();
            c.user = cut(&user, MAX_TEXT).to_owned();
        }
        if c.user.is_empty() {
            "root".clone_into(&mut c.user);
        }
        c.does(state.unwrap_or(""), began);
        if matches!(c.state, State::Running | State::Paused) {
            let _ = json::object(net.unwrap_or(""), true, spare, |name, value| {
                if let ("Ports", Value::Raw(all)) = (name, value) {
                    c.ports = ports(all);
                }
            });
        }
        let mut all = vec![path];
        for a in json::items(arguments.unwrap_or("[]")).flatten() {
            let mut argument = String::new();
            let _ = json::string(a, &mut argument);
            all.push(argument);
        }
        let all = all.iter().map(String::as_bytes);
        command::line(all, b"-", &mut c.command);
        c.about = About::of_files(host, points, volumes);
        c
    }

    /// Takes what Docker last knew of whether it runs.
    fn does(&mut self, state: &str, began: bool) {
        let (mut running, mut paused, mut restarting, mut dead) = (false, false, false, false);
        let _ = json::object(state, true, &mut Spare::default(), |name, value| {
            match (name, value) {
                ("Running", Value::Bool(yes)) => running = yes,
                ("Paused", Value::Bool(yes)) => paused = yes,
                ("Restarting", Value::Bool(yes)) => restarting = yes,
                ("Dead", Value::Bool(yes)) => dead = yes,
                ("ExitCode", Value::Number(n)) => self.exit_code = n.parse().unwrap_or(0),
                ("StartedAt", v) => self.started = when(v),
                ("FinishedAt", v) => self.ended = when(v),
                _ => {}
            }
        });
        self.state = if dead {
            State::Dead
        } else if restarting {
            // It runs at the same time, by what Docker writes.
            State::Restarting
        } else if paused {
            State::Paused
        } else if running {
            State::Running
        } else if began || self.started > 0 {
            State::Ended
        } else {
            State::Made
        };
    }

    fn write(&self, id: &str, to: &mut Body) {
        let a = &self.about;
        let n = |n: i64| u64::try_from(n).unwrap_or(0);
        to.item(CONTAINERS, MAX_CONTAINERS, |p| {
            p.text(1, self.name.as_bytes());
            p.text(2, id.as_bytes());
            p.text(3, self.image.as_bytes());
            p.number(4, self.state as u64);
            p.number(5, n(self.made));
            p.number(6, n(self.started));
            p.number(7, n(self.ended));
            // As protobuf has a negative one, which Windows ends with.
            p.number(8, i64::from(self.exit_code).cast_unsigned());
            p.text(9, &self.command);
            p.text(10, self.user.as_bytes());
            p.text(11, self.ports.as_bytes());
            p.number(12, a.privileged.into());
            p.text(13, a.mounts.as_bytes());
            p.text(14, a.shares.as_bytes());
            p.text(15, a.capabilities.as_bytes());
            p.text(16, a.devices.as_bytes());
            p.text(17, a.security.as_bytes());
        });
    }
}

/// The ports of the host that lead to one of the container, as in
/// `0.0.0.0:8080->80/tcp`, from `{"80/tcp": [{"HostIp": ..., "HostPort": ...}]}`.
fn ports(all: &str) -> String {
    let mut told = String::new();
    let _ = json::object(all, true, &mut Spare::default(), |inside, value| {
        let Value::Raw(list) = value else { return };
        for one in json::items(list).flatten() {
            let [address, port] = texts(one, ["HostIp", "HostPort"]);
            let address = if address.contains(':') {
                format!("[{address}]")
            } else {
                address
            };
            let comma = if told.is_empty() { "" } else { ", " };
            let one = format!("{comma}{address}:{port}->{inside}");
            if told.len() + one.len() <= MAX_PORTS_BYTES {
                told.push_str(&one);
            }
        }
    });
    told
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use std::time::Duration;

    use kinetio_http::protobuf::Message;

    use super::*;

    #[derive(Message, Default, Debug, PartialEq)]
    struct Told {
        #[proto(2)]
        left_out: u32,
        #[proto(10)]
        containers: Vec<One>,
    }

    #[derive(Message, Default, Debug, PartialEq, Clone)]
    struct One {
        #[proto(1)]
        name: String,
        #[proto(3)]
        image: String,
        #[proto(4)]
        state: u32,
        #[proto(6)]
        started: i64,
        #[proto(7)]
        ended: i64,
        #[proto(8)]
        exit_code: i32,
        #[proto(9)]
        command: String,
        #[proto(10)]
        user: String,
        #[proto(11)]
        ports: String,
        #[proto(12)]
        privileged: bool,
        #[proto(13)]
        mounts: String,
        #[proto(14)]
        shares: String,
        #[proto(17)]
        security: String,
    }

    /// A Docker in a folder, which is deleted in the end.
    struct Docker(PathBuf);

    impl Docker {
        fn new(name: &str) -> Docker {
            let dir = std::env::temp_dir();
            let dir = dir.join(format!("wardeon-docker-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(dir.join("containers")).unwrap();
            Docker(dir)
        }

        /// The folder of the container with the number `n`.
        fn of(&self, n: usize) -> PathBuf {
            self.0.join("containers").join(format!("{n:064x}"))
        }

        fn has(&self, n: usize, own: &str, host: &str) {
            std::fs::create_dir_all(self.of(n)).unwrap();
            let [a, b] = FILES;
            std::fs::write(self.of(n).join(a), own).unwrap();
            std::fs::write(self.of(n).join(b), host).unwrap();
        }

        fn at(&self) -> Containers {
            Containers::new(self.0.join("containers"))
        }
    }

    impl Drop for Docker {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn look(at: &mut Containers, again: bool) -> Option<Told> {
        let mut body = Body::default();
        let wrote = at.write(again, &mut body).unwrap();
        wrote.then(|| Told::decode(body.done()).unwrap())
    }

    /// What Docker 29 writes of one, as far as it matters here.
    fn own(name: &str, state: &str, more: &str) -> String {
        format!(
            r#"{{"StreamConfig":{{}},"State":{{{state},"Error":"","Health":null}},"ID":"x","Created":"2027-01-02T07:57:51Z","Managed":false,"Path":"sh","Args":["-c","exit 3"],"Config":{{"Hostname":"vm","User":"","Env":["DB_PASSWORD=hunter2"],"Image":"busybox","Labels":{{}}}},"Image":"sha256:850f","Name":"/{name}","RestartCount":0{more}}}"#
        )
    }

    #[cfg(unix)]
    const NEVER: &str = "0001-01-01T00:00:00Z";
    const PLAIN: &str = r#"{"NetworkMode":"bridge","Privileged":false,"CapAdd":null,"Devices":[]}"#;
    #[cfg(unix)]
    const BEGAN: i64 = 1_798_876_672_000_000_000;

    // The paths are those of Linux, and only there the agent looks for any.
    #[cfg(unix)]
    #[test]
    fn each_is_told_with_what_it_does_and_what_it_has_of_its_host() {
        let docker = Docker::new("each");
        let up = r#""Running":true,"Paused":false,"ExitCode":0,"StartedAt":"2027-01-02T07:57:52Z","FinishedAt":"0001-01-01T00:00:00Z""#;
        let more = r#","HasBeenStartedBefore":true,"NetworkSettings":{"Networks":{"a.b":{"Ports":1}},"Ports":{"443/tcp":null,"53/udp":[{"HostIp":"127.0.0.1","HostPort":"5353"}],"80/tcp":[{"HostIp":"0.0.0.0","HostPort":"8080"},{"HostIp":"::","HostPort":"8080"}]}},"MountPoints":{"/d.a":{"Source":"/var/lib/docker/volumes/vol1/_data","Destination":"/d.a","RW":true,"Name":"vol1","Type":"volume"},"/host":{"Source":"/etc","Destination":"/host","RW":false,"Name":"","Type":"bind","Spec":{"Type":"bind"}},"/r":{"Source":"/var/lib/docker/volumes/root/_data","Destination":"/r","RW":true,"Name":"root","Type":"volume"},"/u":{"Destination":"/u","Name":"../secret","Type":"volume"}}"#;
        docker.has(
            2,
            &own("shop", up, more),
            r#"{"NetworkMode":"host","PidMode":"host","Privileged":true,"SecurityOpt":["label=disable"]}"#,
        );
        for (volume, device) in [("vol1", ""), ("root", "//root/."), ("../secret", "/secret")] {
            let folder = docker.0.join("volumes").join(volume);
            std::fs::create_dir_all(&folder).unwrap();
            let says = format!(r#"{{"MountType":"none","MountDevice":"{device}"}}"#);
            std::fs::write(folder.join("opts.json"), says).unwrap();
        }
        let ended = r#""Running":false,"ExitCode":3,"StartedAt":"2027-01-02T07:57:52Z","FinishedAt":"2027-01-02T07:57:53Z""#;
        docker.has(
            1,
            &own("job", ended, r#","NetworkSettings":{"Ports":null}"#),
            PLAIN,
        );
        let made = format!(r#""Running":false,"StartedAt":"{NEVER}","FinishedAt":"{NEVER}""#);
        docker.has(3, &own("made", &made, ""), PLAIN);
        // Somebody asked for it here.
        docker.has(
            7,
            &own("s2", r#""Running":true"#, ""),
            r#"{"SecurityOpt":["label=disable"]}"#,
        );
        for (n, state, as_told) in [
            (4, r#""Running":true,"Paused":true"#, 3),
            (5, r#""Running":true,"Restarting":true"#, 4),
            (6, r#""Running":false,"Dead":true"#, 6),
        ] {
            docker.has(n, &own(&format!("s{as_told}"), state, ""), PLAIN);
        }

        let told = look(&mut docker.at(), false).unwrap();
        let job = One {
            name: "job".into(),
            image: "busybox".into(),
            state: 5,
            started: BEGAN,
            ended: BEGAN + 1_000_000_000,
            exit_code: 3,
            command: "sh -c exit 3".into(),
            user: "root".into(),
            ..One::default()
        };
        let shop = One {
            name: "shop".into(),
            state: 2,
            ended: 0,
            exit_code: 0,
            ports: "127.0.0.1:5353->53/udp, 0.0.0.0:8080->80/tcp, [::]:8080->80/tcp".into(),
            privileged: true,
            mounts: "/root:/r, /etc:/host:ro".into(),
            shares: "network, pid".into(),
            ..job.clone()
        };
        let made = One {
            name: "made".into(),
            state: 1,
            started: 0,
            ended: 0,
            exit_code: 0,
            ..job.clone()
        };
        assert_eq!(told.containers[..3], [job, shop, made]);
        let rest = told.containers[3..].iter();
        assert!(
            rest.clone().all(|c| c.name == format!("s{}", c.state)),
            "{rest:?}"
        );
        assert_eq!(rest.len(), 4);
        assert_eq!(told.containers[6].security, "label=disable");
    }

    #[test]
    fn no_password_of_a_container_is_told() {
        let docker = Docker::new("secret");
        let own = own("db", r#""Running":true"#, "");
        let own = own.replace(
            r#"["-c","exit 3"]"#,
            r#"["--password=hunter2","--token","hunter2"]"#,
        );
        docker.has(1, &own, PLAIN);
        let mut body = Body::default();
        assert!(docker.at().write(false, &mut body).unwrap());
        let all = String::from_utf8_lossy(body.done()).into_owned();
        assert!(all.contains("sh --password=*** --token ***"), "{all}");
        assert!(!all.contains("hunter2"), "{all}");
    }

    #[test]
    fn they_are_told_again_only_when_something_about_one_changed() {
        let docker = Docker::new("again");
        let mut at = docker.at();
        assert_eq!(look(&mut at, false), Some(Told::default()));
        assert_eq!(look(&mut at, false), None);
        docker.has(1, &own("a", r#""Running":true"#, ""), PLAIN);
        // One that is being made has no files yet.
        std::fs::create_dir(docker.of(2)).unwrap();
        let names = |t: Option<Told>| -> Vec<String> {
            t.unwrap().containers.into_iter().map(|c| c.name).collect()
        };
        assert_eq!(names(look(&mut at, false)), ["a"]);
        assert_eq!(look(&mut at, false), None);
        assert_eq!(names(look(&mut at, true)), ["a"]);
        docker.has(2, &own("b", r#""Running":true"#, ""), PLAIN);
        assert_eq!(names(look(&mut at, false)), ["a", "b"]);
        docker.has(2, &own("b", r#""Running":false"#, ""), PLAIN);
        assert!(look(&mut at, false).is_some());
        // Only the second of its files.
        let host = docker.of(2).join("hostconfig.json");
        std::fs::write(host, r#"{"Privileged":true}"#).unwrap();
        assert!(look(&mut at, false).unwrap().containers[1].privileged);
        std::fs::remove_dir_all(docker.of(1)).unwrap();
        assert_eq!(names(look(&mut at, false)), ["b"]);
        std::fs::remove_dir_all(docker.0.join("containers")).unwrap();
        assert_eq!(look(&mut at, false), Some(Told::default()));
    }

    /// Docker may write a file twice within one tick of the clock.
    #[test]
    fn a_change_that_leaves_the_same_time_and_length_is_told() {
        let docker = Docker::new("tick");
        let tick = SystemTime::now() - Duration::from_millis(1500);
        let write = |name| {
            docker.has(1, &own(name, r#""Running":true"#, ""), PLAIN);
            for f in FILES {
                let file = docker.of(1).join(f);
                let file = std::fs::File::options().write(true).open(file);
                file.unwrap().set_modified(tick).unwrap();
            }
        };
        let mut at = docker.at();
        write("front");
        assert_eq!(look(&mut at, false).unwrap().containers[0].name, "front");
        write("shops");
        std::thread::sleep(Duration::from_millis(700));
        assert_eq!(look(&mut at, false).unwrap().containers[0].name, "shops");
        assert_eq!(look(&mut at, false), None);
    }

    #[test]
    fn what_makes_no_sense_hides_no_other_and_too_many_are_counted() {
        let docker = Docker::new("odd");
        let whole = own("a", r#""Running":true"#, "");
        docker.has(1, &whole, PLAIN);
        docker.has(2, whole.get(..whole.len() / 2).unwrap(), "{");
        docker.has(3, "no json", "[]");
        docker.has(4, "", "");
        let large = std::fs::File::create(docker.of(4).join("config.v2.json")).unwrap();
        large.set_len(MAX_FILE_BYTES + 1).unwrap();
        std::fs::write(docker.of(3).join("config.v2.json"), b"{\"Name\":\"\xff\"}").unwrap();
        std::fs::create_dir(docker.0.join("containers/lost+found")).unwrap();
        let told = look(&mut docker.at(), false).unwrap();
        let names: Vec<&str> = told.containers.iter().map(|c| c.name.as_str()).collect();
        assert_eq!((names, told.left_out), (vec!["a", "", "", ""], 0));
        for n in 5..MAX_CONTAINERS + 4 {
            std::fs::create_dir(docker.of(n)).unwrap();
        }
        let told = look(&mut docker.at(), false).unwrap();
        assert_eq!((told.containers.len(), told.left_out), (4, 3));
    }
}
