// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The agent's settings, all from the environment, all checked at start:
//! a value the agent cannot use stops it with a message naming the setting,
//! rather than being replaced quietly.

use std::io;
use std::net::IpAddr;
use std::path::PathBuf;

use wardeon_agent::tail::Start;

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
    pub start: Start,
    pub max_line: usize,
    /// Where positions are saved; `None` to save nothing.
    pub state: Option<PathBuf>,
}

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

impl Config {
    pub fn from_env() -> io::Result<Config> {
        Config::from(|k| std::env::var(k).ok())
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
            .or_else(|| std::fs::read_to_string("/etc/hostname").ok())
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "unknown".to_owned());
        let files: Vec<PathBuf> = get("WARDEON_AGENT_FILES")
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .collect();
        if files.len() > MAX_FILES {
            return Err(bad(
                "WARDEON_AGENT_FILES",
                format!("at most {MAX_FILES} files, got {}", files.len()),
            ));
        }
        if let Some(p) = files.iter().find(|p| !p.is_absolute()) {
            return Err(bad(
                "WARDEON_AGENT_FILES",
                format!("paths must be absolute, got {}", p.display()),
            ));
        }
        let journald = on_off("WARDEON_AGENT_JOURNALD", &get)?
            .unwrap_or_else(|| std::path::Path::new("/run/systemd/journal").exists());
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
            None => Some(PathBuf::from("/var/lib/wardeon-agent/positions")),
        };
        Ok(Config {
            hub,
            name,
            key,
            ca,
            files,
            journald,
            start,
            max_line,
            state,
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
        let c = with(&[(
            "WARDEON_AGENT_FILES",
            "/var/log/auth.log, /var/log/nginx/access.log",
        )])
        .ok();
        assert_eq!(c.map(|c| c.files.len()), Some(2));
        assert!(with(&[("WARDEON_AGENT_FILES", "auth.log")]).is_err());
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
        ] {
            assert!(with(&[(k, v)]).is_err(), "{k}={v} was accepted");
        }
    }
}
