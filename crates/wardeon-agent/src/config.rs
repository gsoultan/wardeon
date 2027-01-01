// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The agent's settings, from the environment or its own file, all checked at
//! start: a value the agent cannot use stops it with a message naming the
//! setting, rather than being replaced quietly.

use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use wardeon_agent::integrity::Scope;
use wardeon_agent::tail::Start;
use wardeon_agent::update::AGENT;
use wardeon_agent::winlog::Log;
use wardeon_update::command;

use crate::system;

/// Most files one agent follows. Each costs one 64 KiB buffer and two
/// system calls a poll.
pub const MAX_FILES: usize = 256;

/// Longest line kept by default, and the most the setting accepts.
const DEFAULT_MAX_LINE: usize = 16 * 1024;
const MAX_MAX_LINE: usize = 1024 * 1024;

/// More than any key the hub gives.
const MAX_KEY_BYTES: usize = 256;

pub struct Config {
    /// The hub, as `http://host:port`.
    pub hub: String,
    /// The name this host's events carry.
    pub name: String,
    /// What the hub knows this agent by.
    pub key: String,
    /// Certificates to trust instead of the system's, in PEM.
    pub ca: Option<PathBuf>,
    pub files: Vec<PathBuf>,
    pub journald: bool,
    /// The logs of Windows to read.
    pub logs: Vec<Log>,
    pub start: Start,
    pub max_line: usize,
    /// Where positions are saved; `None` to save nothing.
    pub state: Option<PathBuf>,
    /// The files whose integrity is checked; `None` to check none.
    pub integrity: Option<Scope>,
    /// Where what they were like is saved; `None` to save nothing.
    pub baseline: Option<PathBuf>,
    /// Where the service looks that installs new versions. Set by the unit
    /// in the package, which comes with that service.
    pub updates: Option<PathBuf>,
    /// Where it says what came of one.
    pub report: PathBuf,
}

/// Most paths to check or to skip.
const MAX_PATHS: usize = 64;

/// Most logs of Windows to read, which is what it can wait for at once, and
/// most kinds of events to leave out in all of them.
const MAX_LOGS: usize = 64;
const MAX_SKIPPED: usize = 256;

fn bad(name: &str, why: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, format!("{name}: {why}"))
}

/// A setting that is on or off, or not set.
fn on_off(name: &str, get: &impl Fn(&str) -> Option<String>) -> io::Result<Option<bool>> {
    match get(name).as_deref().map(str::trim) {
        None | Some("") => Ok(None),
        Some("on" | "true" | "1") => Ok(Some(true)),
        Some("off" | "false" | "0") => Ok(Some(false)),
        Some(v) => Err(bad(name, format!("must be on or off, got {v:?}"))),
    }
}

/// Whether the hub at `url` is on this host.
fn loopback(url: &str) -> bool {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
    // `user@host`: what is before the @ is not where it goes.
    let host = host.rsplit('@').next().unwrap_or_default();
    let host = match host.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or_default(),
        None => host.split(':').next().unwrap_or_default(),
    };
    host == "localhost" || host.parse::<IpAddr>().is_ok_and(|a| a.is_loopback())
}

/// A setting that is a list of absolute paths.
fn paths(
    name: &str,
    default: String,
    max: usize,
    get: &impl Fn(&str) -> Option<String>,
) -> io::Result<Vec<PathBuf>> {
    let listed = get(name).unwrap_or(default);
    let parts = listed.split(',').map(str::trim).filter(|s| !s.is_empty());
    // With one kind of slash between their parts.
    let paths: Vec<PathBuf> = parts.map(|p| Path::new(p).components().collect()).collect();
    if paths.len() > max {
        return Err(bad(name, format!("at most {max}, got {}", paths.len())));
    }
    if let Some(p) = paths.iter().find(|p| !p.is_absolute()) {
        let why = format!("paths must be absolute, got {}", p.display());
        return Err(bad(name, why));
    }
    if let Some(p) = paths.iter().find(|p| p.iter().any(|c| c == "..")) {
        return Err(bad(
            name,
            format!("paths must not go up, got {}", p.display()),
        ));
    }
    Ok(paths)
}

/// The logs of Windows to read. What to leave out is a list of numbers, with
/// the name of a log before those that are of that one: `Security:4634,4658`.
fn logs(get: &impl Fn(&str) -> Option<String>) -> io::Result<Vec<Log>> {
    const LOGS: &str = "WARDEON_AGENT_EVENT_LOGS";
    const SKIP: &str = "WARDEON_AGENT_EVENT_SKIP";
    let listed = get(LOGS).unwrap_or_else(|| system::EVENT_LOGS.into());
    let mut logs: Vec<Log> = Vec::new();
    for name in listed.split(',').map(str::trim).filter(|n| !n.is_empty()) {
        // Windows does not mind capitals in it.
        if logs.iter().any(|l| l.name.eq_ignore_ascii_case(name)) {
            continue;
        }
        let name = name.to_owned();
        logs.push(Log {
            name,
            skip: Vec::new(),
        });
    }
    if !cfg!(windows) && !logs.is_empty() {
        return Err(bad(LOGS, "only Windows has these logs".into()));
    }
    if logs.len() > MAX_LOGS {
        return Err(bad(LOGS, format!("at most {MAX_LOGS}, got {}", logs.len())));
    }
    let listed = get(SKIP).unwrap_or_else(|| system::EVENT_SKIP.into());
    let mut of: Option<String> = None;
    let mut number = 0;
    for part in listed.split(',').map(str::trim).filter(|n| !n.is_empty()) {
        let id = match part.rsplit_once(':') {
            Some((name, id)) => {
                of = Some(name.trim().to_owned());
                id.trim()
            }
            None => part,
        };
        let (Some(of), Ok(id)) = (&of, id.parse::<u32>()) else {
            let why = format!("must be like Security:4634,4658,System:7036, got {part:?}");
            return Err(bad(SKIP, why));
        };
        number += 1;
        // One that is not read has nothing to leave out.
        if let Some(log) = logs.iter_mut().find(|l| l.name.eq_ignore_ascii_case(of)) {
            log.skip.push(id);
        }
    }
    if number > MAX_SKIPPED {
        return Err(bad(SKIP, format!("at most {MAX_SKIPPED}, got {number}")));
    }
    Ok(logs)
}

impl Config {
    /// From the environment, and from the agent's own file what is not there.
    pub fn load() -> io::Result<Config> {
        let file = system::settings()?;
        let in_file = |k: &str| file.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
        Config::from(|k| std::env::var(k).ok().or_else(|| in_file(k)))
    }

    /// Reads settings through `get`, so tests need not touch the process
    /// environment.
    pub fn from(get: impl Fn(&str) -> Option<String>) -> io::Result<Config> {
        let hub = get("WARDEON_AGENT_HUB").unwrap_or_else(|| "http://127.0.0.1:7880".to_owned());
        if !hub.starts_with("http://") && !hub.starts_with("https://") {
            return Err(bad(
                "WARDEON_AGENT_HUB",
                format!("must start with http:// or https://, got {hub:?}"),
            ));
        }
        let insecure = on_off("WARDEON_AGENT_INSECURE_HTTP", &get)?.unwrap_or(false);
        if hub.starts_with("http://") && !loopback(&hub) && !insecure {
            return Err(bad(
                "WARDEON_AGENT_HUB",
                format!(
                    "{hub} is another machine without TLS, so anybody between here and there \
                     could read this host's logs and its key; use https://, or set \
                     WARDEON_AGENT_INSECURE_HTTP=on if the network itself is private and encrypted"
                ),
            ));
        }
        let key = get("WARDEON_AGENT_KEY").unwrap_or_default();
        let key = key.trim().to_owned();
        if key.is_empty() || key.len() > MAX_KEY_BYTES || !key.bytes().all(|b| b.is_ascii_graphic())
        {
            // The value itself is not repeated: it may be most of a key.
            return Err(bad(
                "WARDEON_AGENT_KEY",
                "must be the key the hub gave this agent; get one on the console's Agents page, \
                 or with `wardeon-hub agent add NAME` on the hub's host"
                    .into(),
            ));
        }
        let ca = get("WARDEON_AGENT_CA")
            .filter(|v| !v.trim().is_empty())
            .map(|v| PathBuf::from(v.trim()));
        let name = get("WARDEON_AGENT_NAME")
            .or_else(system::host_name)
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "unknown".to_owned());
        let files = paths("WARDEON_AGENT_FILES", String::new(), MAX_FILES, &get)?;
        let integrity = Scope {
            paths: paths(
                "WARDEON_AGENT_INTEGRITY_PATHS",
                system::integrity_paths(),
                MAX_PATHS,
                &get,
            )?,
            skip: paths(
                "WARDEON_AGENT_INTEGRITY_SKIP",
                system::integrity_skip(),
                MAX_PATHS,
                &get,
            )?,
        }
        .by_real_names();
        let checks = on_off("WARDEON_AGENT_INTEGRITY", &get)?.unwrap_or(true);
        let journald = on_off("WARDEON_AGENT_JOURNALD", &get)?
            .unwrap_or_else(|| Path::new("/run/systemd/journal").exists());
        let start = match get("WARDEON_AGENT_START").as_deref().map(str::trim) {
            None | Some("" | "end") => Start::End,
            Some("beginning") => Start::Beginning,
            Some(v) => {
                return Err(bad(
                    "WARDEON_AGENT_START",
                    format!("must be end or beginning, got {v:?}"),
                ));
            }
        };
        let max_line = match get("WARDEON_AGENT_MAX_LINE") {
            None => DEFAULT_MAX_LINE,
            Some(v) => match v.trim().parse::<usize>() {
                Ok(n) if (256..=MAX_MAX_LINE).contains(&n) => n,
                _ => {
                    return Err(bad(
                        "WARDEON_AGENT_MAX_LINE",
                        format!("must be 256 to {MAX_MAX_LINE} bytes, got {v:?}"),
                    ));
                }
            },
        };
        let state = match get("WARDEON_AGENT_STATE") {
            Some(v) if v.trim() == "off" => None,
            Some(v) => Some(PathBuf::from(v.trim())),
            None => Some(system::positions()),
        };
        let baseline = state.as_ref().map(|p| p.with_file_name("baseline"));
        Ok(Config {
            hub,
            name,
            key,
            ca,
            files,
            journald,
            logs: logs(&get)?,
            start,
            max_line,
            state,
            integrity: checks.then_some(integrity),
            baseline,
            updates: get(command::FOLDER).map(PathBuf::from),
            report: get("WARDEON_UPDATE_REPORT")
                .map_or_else(|| command::report_of(AGENT), PathBuf::from),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with(pairs: &[(&str, &str)]) -> io::Result<Config> {
        let owned: Vec<(String, String)> = pairs
            .iter()
            .chain(&[("WARDEON_AGENT_KEY", "wardeon_agent_1")])
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        Config::from(move |k| owned.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone()))
    }

    #[test]
    fn defaults_are_safe() {
        let c = with(&[("WARDEON_AGENT_NAME", "web-01")]).ok();
        let c = c.as_ref();
        assert_eq!(c.map(|c| c.hub.as_str()), Some("http://127.0.0.1:7880"));
        assert_eq!(c.map(|c| c.start), Some(Start::End));
        assert_eq!(c.map(|c| c.files.len()), Some(0));
    }

    #[test]
    fn files_are_listed_and_must_be_absolute() {
        let two = if cfg!(windows) {
            r"C:\logs\a.log, d:/logs/b.log"
        } else {
            "/var/log/auth.log, /var/log/nginx/access.log"
        };
        let c = with(&[("WARDEON_AGENT_FILES", two)]).ok();
        let files = c.map(|c| c.files).unwrap_or_default();
        assert_eq!(files.len(), 2);
        // One kind of slash is enough.
        let slash = |p: &PathBuf| p.to_string_lossy().contains('/');
        assert!(files.iter().all(|p| slash(p) != cfg!(windows)));
        assert!(with(&[("WARDEON_AGENT_FILES", "auth.log")]).is_err());
    }

    #[test]
    fn integrity_is_checked_unless_turned_off_and_paths_must_make_sense() {
        let scope = |pairs| with(pairs).map(|c| c.integrity);
        let default = scope(&[]).ok().flatten().unwrap_or_default();
        let (keys, skipped, number, own) = if cfg!(windows) {
            let tasks = r"C:\Windows\System32\Tasks\Microsoft\Windows\UpdateOrchestrator";
            (r"C:\Users\*\.ssh", tasks, 40, r"D:\www")
        } else {
            ("/home/*/.ssh", "/etc/mtab", 12, "/srv/www")
        };
        let has = |all: &[PathBuf], one: &str| {
            let same = |p: &PathBuf| p.to_string_lossy().eq_ignore_ascii_case(one);
            all.iter().any(same)
        };
        assert!(has(&default.paths, keys), "{:?}", default.paths);
        assert!(has(&default.skip, skipped), "{:?}", default.skip);
        assert_eq!(default.paths.len(), number);
        let off = scope(&[("WARDEON_AGENT_INTEGRITY", "off")]);
        assert!(off.is_ok_and(|s| s.is_none()));
        let one = scope(&[("WARDEON_AGENT_INTEGRITY_PATHS", &format!(" {own} "))]);
        let one = one.ok().flatten().unwrap_or_default();
        assert_eq!(one.paths, [PathBuf::from(own)]);
        for wrong in ["etc", "/srv/../etc", r"C:\srv\..\etc"] {
            for name in ["PATHS", "SKIP"] {
                let name = format!("WARDEON_AGENT_INTEGRITY_{name}");
                let e = with(&[(&name, wrong)]).err().map(|e| e.to_string());
                assert!(e.is_some_and(|e| e.contains(&name)), "{name} {wrong}");
            }
        }
    }

    #[test]
    fn logs_of_windows_are_read_there_without_what_is_only_noise() {
        let logs = |pairs| with(pairs).map(|c| c.logs);
        if !cfg!(windows) {
            assert!(logs(&[]).is_ok_and(|l| l.is_empty()));
            let e = logs(&[("WARDEON_AGENT_EVENT_LOGS", "Security")]);
            assert!(e.is_err_and(|e| e.to_string().contains("only Windows")));
            return;
        }
        let of = |name: &str, skip: &[u32]| Log {
            name: name.into(),
            skip: skip.into(),
        };
        let default = logs(&[]).unwrap_or_default();
        let security = default.iter().find(|l| l.name == "Security");
        assert!(security.is_some_and(|l| l.skip.contains(&5156) && !l.skip.contains(&4625)));
        assert!(default.len() > 9);
        let set = [
            (
                "WARDEON_AGENT_EVENT_LOGS",
                "Security, A B/Operational,security",
            ),
            (
                "WARDEON_AGENT_EVENT_SKIP",
                "SECURITY:1, 2,System:3,A B/Operational: 4",
            ),
        ];
        let want = [of("Security", &[1, 2]), of("A B/Operational", &[4])];
        assert_eq!(logs(&set).unwrap_or_default(), want);
        assert!(logs(&[("WARDEON_AGENT_EVENT_LOGS", "")]).is_ok_and(|l| l.is_empty()));
    }

    /// Whoever can read the key can send events as this host.
    #[test]
    fn the_key_does_not_cross_a_network_in_the_clear() {
        for near in [
            "http://127.0.0.1:7880",
            "http://127.8.8.8",
            "http://localhost:7880/",
            "http://[::1]:7880",
            "https://hub.example.com",
        ] {
            assert!(with(&[("WARDEON_AGENT_HUB", near)]).is_ok(), "{near}");
        }
        for far in [
            "http://hub.example.com:7880",
            "http://10.0.0.5:7880",
            "http://localhost.example.com",
            "http://127.0.0.1@evil.example:80",
            "http://127.0.0.1:80@evil.example",
            "http://evil.example?@localhost",
            "http://evil.example#@localhost",
            "http://[2001:db8::1]:7880",
            "http://",
        ] {
            let e = with(&[("WARDEON_AGENT_HUB", far)]).err();
            let e = e.map(|e| e.to_string()).unwrap_or_default();
            assert!(e.contains("without TLS"), "{far}: {e}");
            let on = ("WARDEON_AGENT_INSECURE_HTTP", "on");
            assert!(with(&[("WARDEON_AGENT_HUB", far), on]).is_ok(), "{far}");
        }
    }

    #[test]
    fn unusable_values_stop_the_agent() {
        for (k, v) in [
            ("WARDEON_AGENT_HUB", "127.0.0.1:7880"),
            ("WARDEON_AGENT_JOURNALD", "maybe"),
            ("WARDEON_AGENT_START", "middle"),
            ("WARDEON_AGENT_MAX_LINE", "10"),
            ("WARDEON_AGENT_KEY", ""),
            ("WARDEON_AGENT_KEY", "two words"),
            ("WARDEON_AGENT_INSECURE_HTTP", "perhaps"),
            ("WARDEON_AGENT_EVENT_SKIP", "4634"),
            ("WARDEON_AGENT_EVENT_SKIP", "Security:logoff"),
        ] {
            assert!(with(&[(k, v)]).is_err(), "{k}={v} was accepted");
        }
    }
}
