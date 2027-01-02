// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The agent's settings, from the environment or its own file, all checked at
//! start: a value the agent cannot use stops it with a message naming the
//! setting, rather than being replaced quietly.

use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use wardeon_agent::container_logs::Names;
use wardeon_agent::integrity::Scope;
use wardeon_agent::registry::{self, Pattern, USUAL};
use wardeon_agent::respond::Allowed;
use wardeon_agent::tail::Start;
use wardeon_agent::update::AGENT;
use wardeon_core::winlog::Log;
use wardeon_update::command;

use crate::system;

/// Where the hub is if nobody says.
pub const HUB: &str = "http://127.0.0.1:7880";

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
    /// Which of `files` is the log of Linux's audit, and what not to send of
    /// it.
    pub audit: Option<Audit>,
    /// The folder in which Docker keeps its containers, and those whose logs
    /// to read.
    pub containers: PathBuf,
    pub container_logs: Option<Names>,
    /// The logs of Windows to read.
    pub logs: Vec<Log>,
    pub start: Start,
    pub max_line: usize,
    /// Where positions are saved; `None` to save nothing.
    pub state: Option<PathBuf>,
    /// The same of what is in the registry, on Windows.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub registry: Option<registry::Scope>,
    /// Where what was in it is kept between runs; `None` to forget it.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub registry_state: Option<PathBuf>,
    /// The files whose integrity is checked; `None` to check none.
    pub integrity: Option<Scope>,
    /// Where what they were like is saved; `None` to save nothing.
    pub baseline: Option<PathBuf>,
    /// Whether the hub is told what is on this host.
    pub inventory: bool,
    /// What the hub may do on this host.
    pub respond: Allowed,
    /// Where the service looks that installs new versions. Set by the unit
    /// in the package, which comes with that service.
    pub updates: Option<PathBuf>,
    /// Where it says what came of one.
    pub report: PathBuf,
}

/// The log of Linux's audit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Audit {
    pub path: PathBuf,
    /// The kinds of records nobody wants; `CRED_*` is all that begin so.
    pub skip: Vec<String>,
}

/// What nobody wants of it: what those who make containers do all day.
const AUDIT_NOISE: &str = "NETFILTER_CFG,BPF";
/// The same where the journal tells it, in words: who signed in, what was run
/// with sudo, which services began.
const AUDIT_TWICE: &str = "USER_AUTH,USER_ACCT,USER_START,USER_END,USER_LOGIN,USER_LOGOUT,\
    USER_CMD,USER_ERR,USER_MGMT,USER_CHAUTHTOK,CRED_*,LOGIN,SERVICE_*,SYSTEM_*,CRYPTO_*,\
    ADD_*,DEL_*,GRP_*,NETFILTER_CFG,BPF";

/// The log of the audit: where it is, or whether to read it where it usually
/// is. One that is not there is waited for.
fn audit(journald: bool, get: &impl Fn(&str) -> Option<String>) -> io::Result<Option<Audit>> {
    const AUDIT: &str = "WARDEON_AGENT_AUDIT";
    const SKIP: &str = "WARDEON_AGENT_AUDIT_SKIP";
    let given = get(AUDIT);
    let path = match given.as_deref().map(str::trim) {
        Some("off") => return Ok(None),
        None | Some("" | "on") if system::AUDIT_LOG.is_empty() => {
            return if given.is_some_and(|v| v.trim() == "on") {
                Err(bad(AUDIT, "only Linux has it".into()))
            } else {
                Ok(None)
            };
        }
        None | Some("" | "on") => PathBuf::from(system::AUDIT_LOG),
        Some(v) if Path::new(v).is_absolute() => Path::new(v).components().collect(),
        Some(v) => {
            let why = format!("must be on, off or the absolute path of the log, got {v:?}");
            return Err(bad(AUDIT, why));
        }
    };
    let usual = if journald { AUDIT_TWICE } else { AUDIT_NOISE };
    let listed = get(SKIP).unwrap_or_else(|| usual.into());
    let parts = listed.split(',').map(str::trim).filter(|s| !s.is_empty());
    let skip: Vec<String> = parts.map(str::to_ascii_uppercase).collect();
    if skip.len() > MAX_SKIPPED {
        let why = format!("at most {MAX_SKIPPED}, got {}", skip.len());
        return Err(bad(SKIP, why));
    }
    Ok(Some(Audit { path, skip }))
}

/// Where containers are, and those whose logs to read.
fn containers(get: &impl Fn(&str) -> Option<String>) -> io::Result<(PathBuf, Option<Names>)> {
    const LOGS: &str = "WARDEON_AGENT_CONTAINER_LOGS";
    const FOLDER: &str = "WARDEON_AGENT_CONTAINER_FOLDER";
    let usual = system::CONTAINERS.into();
    let [folder] = paths(FOLDER, usual, 1, get)?
        .try_into()
        .map_err(|_| bad(FOLDER, "must be an absolute path".into()))?;
    let names = Names::read(get(LOGS).as_deref()).map_err(|why| bad(LOGS, why))?;
    Ok((folder, names))
}

/// Most paths to check or to skip.
const MAX_PATHS: usize = 64;
/// The same of keys and values in the registry.
const MAX_KEYS: usize = 256;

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

/// The values of the registry to check, where files are checked. `usual` in
/// the list stands for what is checked without the setting.
fn registry(
    checks: bool,
    get: &impl Fn(&str) -> Option<String>,
) -> io::Result<Option<registry::Scope>> {
    const CHECK: &str = "WARDEON_AGENT_REGISTRY";
    const PATHS: &str = "WARDEON_AGENT_REGISTRY_PATHS";
    const SKIP: &str = "WARDEON_AGENT_REGISTRY_SKIP";
    let list = |name: &str, default: &str| {
        let listed = get(name).unwrap_or_else(|| default.into());
        let mut all: Vec<Pattern> = Vec::new();
        for part in listed.split(',').map(str::trim).filter(|p| !p.is_empty()) {
            let (usual, own) = if part == "usual" {
                (USUAL, None)
            } else {
                (&[][..], Some(part))
            };
            for text in usual.iter().copied().chain(own) {
                let pattern = text.parse().map_err(|e| bad(name, e))?;
                if !all.contains(&pattern) {
                    all.push(pattern);
                }
            }
        }
        if all.len() > MAX_KEYS {
            let why = format!("at most {MAX_KEYS}, got {}", all.len());
            return Err(bad(name, why));
        }
        Ok(all)
    };
    let on = on_off(CHECK, get)?;
    let paths = list(PATHS, if cfg!(windows) { "usual" } else { "" })?;
    let skip = list(SKIP, "")?;
    if !cfg!(windows) && (on == Some(true) || !paths.is_empty()) {
        return Err(bad(CHECK, "only Windows has a registry".into()));
    }
    let checks = checks && on.unwrap_or(true) && !paths.is_empty();
    Ok(checks.then_some(registry::Scope { paths, skip }))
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
        let hub = get("WARDEON_AGENT_HUB").unwrap_or_else(|| HUB.to_owned());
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
        let mut files = paths("WARDEON_AGENT_FILES", String::new(), MAX_FILES, &get)?;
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
        let audit = audit(journald, &get)?;
        if let Some(a) = &audit
            && !files.contains(&a.path)
        {
            files.push(a.path.clone());
        }
        let (containers, container_logs) = containers(&get)?;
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
        let registry_state = state.as_ref().map(|p| p.with_file_name("registry"));
        Ok(Config {
            hub,
            name,
            key,
            ca,
            files,
            journald,
            audit,
            containers,
            container_logs,
            logs: logs(&get)?,
            start,
            max_line,
            state,
            integrity: checks.then_some(integrity),
            baseline,
            inventory: on_off("WARDEON_AGENT_INVENTORY", &get)?.unwrap_or(true),
            respond: Allowed::read(&get).map_err(|(name, why)| bad(name, why))?,
            registry: registry(checks, &get)?,
            registry_state,
            updates: get(command::FOLDER).map_or_else(system::updates, |f| Some(f.into())),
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
        // Nothing but the log of the audit, where there is one.
        let audit = c.and_then(|c| c.audit.as_ref()).map(|a| a.path.clone());
        assert_eq!(audit.is_some(), cfg!(not(windows)));
        assert_eq!(
            c.map(|c| c.files.clone()),
            Some(audit.into_iter().collect())
        );
        assert_eq!(c.map(|c| c.inventory), Some(true));
        let off = with(&[("WARDEON_AGENT_INVENTORY", "off")]);
        assert!(off.is_ok_and(|c| !c.inventory));
    }

    /// On every system the agent runs on: what it can do is of no use to one
    /// that refuses to start once it is allowed.
    #[test]
    fn a_host_allows_what_it_says() {
        let kinds = |c: io::Result<Config>| c.ok().map(|c| c.respond.kinds.len());
        assert_eq!(kinds(with(&[])), Some(0));
        assert_eq!(kinds(with(&[("WARDEON_AGENT_RESPOND", "all")])), Some(4));
        assert_eq!(
            kinds(with(&[("WARDEON_AGENT_RESPOND", "everything")])),
            None
        );
    }

    #[test]
    fn files_are_listed_and_must_be_absolute() {
        let two = if cfg!(windows) {
            r"C:\logs\a.log, d:/logs/b.log"
        } else {
            "/var/log/auth.log, /var/log/nginx/access.log"
        };
        let off = ("WARDEON_AGENT_AUDIT", "off");
        let c = with(&[("WARDEON_AGENT_FILES", two), off]).ok();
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
            (r"C:\Users\*\.ssh", tasks, 41, r"D:\www")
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

    /// The value of `name` in a test event of a rule.
    fn value<'a>(line: &'a str, name: &str) -> Option<&'a str> {
        let (_, rest) = line.split_once(&format!("{name}: "))?;
        let end = match rest.strip_prefix('\'') {
            Some(quoted) => return quoted.split('\'').next(),
            None => rest.find([',', '}']).unwrap_or(rest.len()),
        };
        rest.get(..end)
    }

    /// The lines with the events that the rules in `text` are to find.
    fn attacks(text: &str) -> impl Iterator<Item = &str> {
        let mut attack = false;
        text.lines().filter(move |l| {
            match l.trim() {
                "attack:" => attack = true,
                "benign:" => attack = false,
                _ => return attack && l.contains('{'),
            }
            false
        })
    }

    /// Whether `path` is `of` or below it. A part that is `*` is any one.
    fn is_in(path: &str, of: &std::path::Path) -> bool {
        let of = of.to_string_lossy();
        let mut is = path.split(['/', '\\']);
        let same = |p: &str| {
            is.next()
                .is_some_and(|i| p == "*" || p.eq_ignore_ascii_case(i))
        };
        of.split(['/', '\\']).all(same)
    }

    /// A rule about something that no agent sends looks as if it watched and
    /// does not.
    #[test]
    fn our_rules_are_about_what_an_agent_sends_by_itself() {
        let Ok(c) = with(&[]) else {
            assert!(with(&[]).is_ok(), "the defaults cannot be used");
            return;
        };
        let scope = c.integrity.unwrap_or_default();
        let mut seen = [0; 3];
        for l in attacks(include_str!("../../../rules/integrity.yml")) {
            let Some(path) = value(l, "file.path") else {
                continue;
            };
            if path.starts_with("C:") == cfg!(windows) {
                seen[0] += 1;
                let some = scope.paths.iter().any(|p| is_in(path, p));
                assert!(some, "{path} is not checked");
            }
        }
        for l in attacks(include_str!("../../../rules/registry.yml")) {
            let path = value(l, "registry.path").unwrap_or_default();
            let (key, name) = path.rsplit_once('\\').unwrap_or_default();
            let usual = registry::USUAL.iter().flat_map(|p| p.parse::<Pattern>());
            seen[1] += 1;
            assert!(
                usual.into_iter().any(|p| p.covers(key, name)),
                "{path} is not checked"
            );
        }
        for l in attacks(include_str!("../../../rules/windows.yml")) {
            seen[2] += 1;
            if !cfg!(windows) {
                continue;
            }
            let log = value(l, "Channel").unwrap_or_default();
            let id = value(l, "EventID")
                .and_then(|i| i.parse().ok())
                .unwrap_or(0);
            let read = c.logs.iter().find(|l| l.name == log);
            assert!(
                read.is_some_and(|l| !l.skip.contains(&id)),
                "{log} {id} is not read"
            );
        }
        assert!(seen[0] > 9 && seen[1] > 20 && seen[2] > 50, "{seen:?}");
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

    #[test]
    fn the_audit_of_linux_is_read_without_what_the_journal_tells() {
        let of = |pairs: &[(&str, &str)]| with(pairs).map(|c| (c.files, c.audit));
        let journal = |v| ("WARDEON_AGENT_JOURNALD", v);
        const AUDIT: &str = "WARDEON_AGENT_AUDIT";
        assert!(of(&[(AUDIT, "off")]).is_ok_and(|(f, a)| f.is_empty() && a.is_none()));
        assert!(of(&[(AUDIT, "audit.log")]).is_err_and(|e| e.to_string().contains(AUDIT)));
        if cfg!(windows) {
            assert!(of(&[]).is_ok_and(|(_, a)| a.is_none()));
            assert!(of(&[(AUDIT, "on")]).is_err());
            return;
        }
        let skip = |pairs: &[(&str, &str)]| {
            let audit = of(pairs).ok().and_then(|(_, a)| a);
            audit.map(|a| a.skip).unwrap_or_default()
        };
        let has = |all: &[String], one: &str| all.iter().any(|s| s == one);
        let told = skip(&[journal("on")]);
        assert!(has(&told, "USER_CMD") && has(&told, "CRED_*") && !has(&told, "AVC"));
        assert_eq!(skip(&[journal("off")]), ["NETFILTER_CFG", "BPF"]);
        let own = ("WARDEON_AGENT_AUDIT_SKIP", " avc, ,Tty");
        assert_eq!(skip(&[own]), ["AVC", "TTY"]);
        // It is followed once, as what it is, also if it is a file to send.
        let path = PathBuf::from(system::AUDIT_LOG);
        let file = ("WARDEON_AGENT_FILES", "/a,/var/log/audit/audit.log");
        assert!(of(&[file]).is_ok_and(|(f, _)| f == [PathBuf::from("/a"), path]));
        let moved = of(&[(AUDIT, "/srv//audit.log")])
            .ok()
            .and_then(|(f, a)| Some((f, a?.path)));
        let at = PathBuf::from("/srv/audit.log");
        assert_eq!(moved, Some((vec![at.clone()], at)));
    }

    #[test]
    fn the_registry_is_checked_on_windows_and_where_it_says() {
        const PATHS: &str = "WARDEON_AGENT_REGISTRY_PATHS";
        let scope = |pairs: &[(&str, &str)]| with(pairs).map(|c| c.registry);
        let error = |pair| {
            let e = scope(&[pair]).err().map(|e| e.to_string());
            e.unwrap_or_default()
        };
        if !cfg!(windows) {
            assert!(scope(&[]).is_ok_and(|s| s.is_none()));
            assert!(scope(&[("WARDEON_AGENT_REGISTRY", "off"), (PATHS, "")]).is_ok());
            for set in [
                ("WARDEON_AGENT_REGISTRY", "on"),
                (PATHS, r"HKLM\SOFTWARE\a"),
            ] {
                let e = error(set);
                assert!(e.contains("only Windows"), "{set:?}: {e}");
            }
            return;
        }
        let paths = |pairs| scope(pairs).ok().flatten().map(|s| s.paths);
        let usual = paths(&[]).unwrap_or_default();
        assert_eq!(usual.len(), USUAL.len());
        let more = paths(&[(PATHS, r"HKLM\SOFTWARE\Mine:a|b, usual,usual")]);
        assert_eq!(more.map(|p| p.len()), Some(USUAL.len() + 1));
        let skip = ("WARDEON_AGENT_REGISTRY_SKIP", r"HKLM\SOFTWARE\Mine\**");
        let own = scope(&[(PATHS, r"HKU\*\Mine"), skip]).ok().flatten();
        assert!(own.is_some_and(|s| s.paths.len() == 1 && s.skip.len() == 1));
        for off in [
            ("WARDEON_AGENT_REGISTRY", "off"),
            ("WARDEON_AGENT_INTEGRITY", "off"),
            (PATHS, " "),
        ] {
            assert!(scope(&[off]).is_ok_and(|s| s.is_none()), "{off:?}");
        }
        let many: Vec<_> = (0..=MAX_KEYS)
            .map(|i| format!(r"HKLM\SOFTWARE\{i}"))
            .collect();
        for wrong in [r"HKCU\Software", "C:\\Windows", &many.join(",")] {
            let e = error((PATHS, wrong));
            assert!(e.contains(PATHS), "{e}");
        }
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
