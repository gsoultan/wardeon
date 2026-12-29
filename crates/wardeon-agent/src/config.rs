// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The agent's settings, all from the environment, all checked at start:
//! a value the agent cannot use stops it with a message naming the setting,
//! rather than being replaced quietly.

use std::io;
use std::path::PathBuf;

use wardeon_agent::tail::Start;

/// Most files one agent follows. Each costs one 64 KiB buffer and two
/// system calls a poll.
pub const MAX_FILES: usize = 256;

/// Longest line kept by default, and the most the setting accepts.
const DEFAULT_MAX_LINE: usize = 16 * 1024;
const MAX_MAX_LINE: usize = 1024 * 1024;

pub struct Config {
    /// The hub, as `http://host:port`.
    pub hub: String,
    /// The name this host's events carry.
    pub name: String,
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
        let journald = match get("WARDEON_AGENT_JOURNALD").as_deref().map(str::trim) {
            None | Some("") => std::path::Path::new("/run/systemd/journal").exists(),
            Some("on" | "true" | "1") => true,
            Some("off" | "false" | "0") => false,
            Some(v) => {
                return Err(bad(
                    "WARDEON_AGENT_JOURNALD",
                    format!("must be on or off, got {v:?}"),
                ));
            }
        };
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

    #[test]
    fn unusable_values_stop_the_agent() {
        for (k, v) in [
            ("WARDEON_AGENT_HUB", "127.0.0.1:7880"),
            ("WARDEON_AGENT_JOURNALD", "maybe"),
            ("WARDEON_AGENT_START", "middle"),
            ("WARDEON_AGENT_MAX_LINE", "10"),
        ] {
            assert!(with(&[(k, v)]).is_err(), "{k}={v} was accepted");
        }
    }
}
