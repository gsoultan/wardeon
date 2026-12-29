// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The hub's settings, from environment variables. A value that makes no
//! sense stops the hub at start rather than being quietly replaced.

use std::io;
use std::ops::RangeInclusive;
use std::path::PathBuf;
use std::time::Duration;

use wardeon_update::command;

use crate::update::{self, Mode};

/// Loopback by default: nothing is exposed until an operator chooses to.
const DEFAULT_LISTEN: &str = "127.0.0.1:7880";
const DEFAULT_DATA: &str = "/var/lib/wardeon";

/// One worker, so on a 2 core host shared with Gateon the gateway keeps a
/// core to itself. A typo such as `100` would otherwise start a thread per
/// value on a small host.
const DEFAULT_WORKERS: u64 = 1;
const WORKERS: RangeInclusive<u64> = 1..=64;

/// Disk for events, in MiB. Under the least, a single burst would push out
/// everything before it.
const DEFAULT_DISK_MIB: u64 = 5 * 1024;
const DISK_MIB: RangeInclusive<u64> = 64..=16 * 1024 * 1024;

const DEFAULT_KEEP_DAYS: u64 = 90;
const KEEP_DAYS: RangeInclusive<u64> = 1..=3650;

/// Connections open at once, in all and from one address. A browser opens
/// six at most and an agent has one about half of the time, but all agents
/// behind one NAT have one address. Whoever opens as many and makes the hub
/// hold as much as it can for each makes it take 200 MiB (ADR 0010).
const DEFAULT_CONNECTIONS: u64 = 500;
const CONNECTIONS: RangeInclusive<u64> = 50..=100_000;
const DEFAULT_CONNECTIONS_EACH: u64 = 100;
const CONNECTIONS_EACH: RangeInclusive<u64> = 10..=100_000;

/// The newest release and its files, whatever its number.
const DEFAULT_UPDATES_FROM: &str = "https://github.com/gsoultan/wardeon/releases/latest/download";

const DEFAULT_TELEGRAM: &str = "https://api.telegram.org";

/// What the hub speaks TLS with, both in PEM.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TlsFiles {
    /// The hub's certificate, then those between it and a root.
    pub cert: PathBuf,
    /// Its private key.
    pub key: PathBuf,
}

/// How the hub runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    /// `WARDEON_HUB_LISTEN`: where it listens.
    pub listen: String,
    /// `WARDEON_HUB_WORKERS`: threads that serve requests.
    pub workers: usize,
    /// `WARDEON_HUB_DATA`: the folder it stores everything in.
    pub data: PathBuf,
    /// `WARDEON_HUB_DISK_MIB`: the most disk events may take. The oldest
    /// are deleted first.
    pub disk_bytes: u64,
    /// `WARDEON_HUB_KEEP_DAYS`: how long events are kept.
    pub keep: Duration,
    /// `WARDEON_HUB_RULES`: a folder of the operator's own Sigma rules.
    pub rules: Option<PathBuf>,
    /// `WARDEON_HUB_TLS_CERT` and `WARDEON_HUB_TLS_KEY`: with both, the hub
    /// speaks TLS and nothing else.
    pub tls: Option<TlsFiles>,
    /// `WARDEON_HUB_CONNECTIONS`: the most connections open at once.
    pub connections: usize,
    /// `WARDEON_HUB_CONNECTIONS_EACH`: the most of them from one address
    /// other than this host's own.
    pub connections_each: usize,
    /// `WARDEON_HUB_UPDATES`: whether it looks for releases, and installs
    /// them.
    pub updates: Mode,
    /// `WARDEON_HUB_UPDATES_FROM`: where they are published.
    pub updates_from: String,
    /// `WARDEON_UPDATE_DIR`: where the service looks that installs them. Set
    /// by the unit in the package, which comes with that service.
    pub update_dir: Option<PathBuf>,
    /// `WARDEON_UPDATE_REPORT`: where that service says what came of it.
    pub update_report: PathBuf,
    /// `WARDEON_HUB_TELEGRAM`: where Telegram's bot API answers, for those
    /// who run a server of their own for it.
    pub telegram: String,
}

impl Settings {
    /// Reads the settings with `var`, which gives a variable's value.
    ///
    /// # Errors
    /// If a value is not usable; the message names the variable.
    pub fn read(var: impl Fn(&str) -> Option<String>) -> io::Result<Settings> {
        let number = |name: &str, default: u64, range: RangeInclusive<u64>| match var(name) {
            None => Ok(default),
            Some(v) => v
                .trim()
                .parse::<u64>()
                .ok()
                .filter(|n| range.contains(n))
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!(
                            "{name} must be a whole number from {} to {}, got {v:?}",
                            range.start(),
                            range.end()
                        ),
                    )
                }),
        };
        let workers = number("WARDEON_HUB_WORKERS", DEFAULT_WORKERS, WORKERS)?;
        let mib = number("WARDEON_HUB_DISK_MIB", DEFAULT_DISK_MIB, DISK_MIB)?;
        let days = number("WARDEON_HUB_KEEP_DAYS", DEFAULT_KEEP_DAYS, KEEP_DAYS)?;
        let all = number("WARDEON_HUB_CONNECTIONS", DEFAULT_CONNECTIONS, CONNECTIONS)?;
        let each = number(
            "WARDEON_HUB_CONNECTIONS_EACH",
            DEFAULT_CONNECTIONS_EACH,
            CONNECTIONS_EACH,
        )?;
        let file = |name: &str| var(name).filter(|v| !v.trim().is_empty());
        let tls = match (file("WARDEON_HUB_TLS_CERT"), file("WARDEON_HUB_TLS_KEY")) {
            (None, None) => None,
            (Some(cert), Some(key)) => Some(TlsFiles {
                cert: cert.into(),
                key: key.into(),
            }),
            // Serving without TLS instead would send every password in the
            // clear to somebody who asked for the opposite.
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "WARDEON_HUB_TLS_CERT and WARDEON_HUB_TLS_KEY go together: set both or neither",
                ));
            }
        };
        let updates = match file("WARDEON_HUB_UPDATES").as_deref().map(str::trim) {
            None | Some("tell") => Mode::Tell,
            Some("off") => Mode::Off,
            Some("install") => Mode::Install,
            Some(v) => {
                let why = format!("WARDEON_HUB_UPDATES must be off, tell or install, got {v:?}");
                return Err(io::Error::new(io::ErrorKind::InvalidInput, why));
            }
        };
        let address = |name: &str, default: &str| {
            let v = file(name).unwrap_or_else(|| default.to_owned());
            let v = v.trim().trim_end_matches('/');
            if ["https://", "http://"].iter().any(|s| v.starts_with(s)) {
                return Ok(v.to_owned());
            }
            let why = format!("{name} must begin with https:// or http://, got {v:?}");
            Err(io::Error::new(io::ErrorKind::InvalidInput, why))
        };
        Ok(Settings {
            listen: var("WARDEON_HUB_LISTEN").unwrap_or_else(|| DEFAULT_LISTEN.to_owned()),
            workers: usize::try_from(workers).unwrap_or(1),
            data: var("WARDEON_HUB_DATA").map_or_else(|| DEFAULT_DATA.into(), PathBuf::from),
            disk_bytes: mib * 1024 * 1024,
            keep: Duration::from_secs(days * 24 * 3600),
            rules: file("WARDEON_HUB_RULES").map(PathBuf::from),
            tls,
            connections: usize::try_from(all).unwrap_or(usize::MAX),
            connections_each: usize::try_from(each).unwrap_or(usize::MAX),
            updates,
            updates_from: address("WARDEON_HUB_UPDATES_FROM", DEFAULT_UPDATES_FROM)?,
            update_dir: file(command::FOLDER).map(PathBuf::from),
            update_report: file("WARDEON_UPDATE_REPORT")
                .map_or_else(|| command::report_of(update::HUB), PathBuf::from),
            telegram: address("WARDEON_HUB_TELEGRAM", DEFAULT_TELEGRAM)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with(name: &'static str, value: &'static str) -> io::Result<Settings> {
        Settings::read(|n| (n == name).then(|| value.to_owned()))
    }

    #[test]
    fn unset_means_the_defaults() {
        let s = Settings::read(|_| None).ok();
        let s = s.as_ref();
        assert_eq!(s.map(|s| s.workers), Some(1));
        assert_eq!(s.map(|s| s.listen.as_str()), Some("127.0.0.1:7880"));
        assert_eq!(s.map(|s| s.disk_bytes), Some(5 << 30));
        assert_eq!(s.map(|s| s.keep.as_secs() / 86_400), Some(90));
        assert_eq!(s.map(|s| s.rules.is_none()), Some(true));
        let connections = s.map(|s| (s.connections, s.connections_each));
        assert_eq!(connections, Some((500, 100)));
    }

    #[test]
    fn values_in_range_are_taken() {
        assert_eq!(
            with("WARDEON_HUB_WORKERS", " 2 ").map(|s| s.workers).ok(),
            Some(2)
        );
        assert_eq!(
            with("WARDEON_HUB_DISK_MIB", "64")
                .map(|s| s.disk_bytes)
                .ok(),
            Some(64 << 20)
        );
    }

    #[test]
    fn half_of_tls_is_an_error_and_not_no_tls() {
        for one in ["WARDEON_HUB_TLS_CERT", "WARDEON_HUB_TLS_KEY"] {
            let e = with(one, "/etc/x.pem").err().map(|e| e.to_string());
            assert!(e.is_some_and(|e| e.contains("both or neither")), "{one}");
            assert_eq!(with(one, "").map(|s| s.tls).ok(), Some(None));
        }
        let both = Settings::read(|n| n.contains("TLS").then(|| "/etc/x.pem".to_owned()));
        assert!(both.is_ok_and(|s| s.tls.is_some()));
    }

    #[test]
    fn an_address_is_one_on_the_web() {
        const NAME: &str = "WARDEON_HUB_TELEGRAM";
        let telegram = |v| with(NAME, v).map(|s| s.telegram);
        assert_eq!(telegram("").ok().as_deref(), Some(DEFAULT_TELEGRAM));
        let own = telegram(" http://127.0.0.1:8081/ ").ok();
        assert_eq!(own.as_deref(), Some("http://127.0.0.1:8081"));
        for bad in ["api.telegram.org", "file:///etc", "/"] {
            let e = telegram(bad).err().map(|e| e.to_string());
            assert!(e.is_some_and(|e| e.contains(NAME)), "{bad}");
        }
    }

    #[test]
    fn values_out_of_range_or_not_numbers_stop_the_hub_and_name_the_setting() {
        for (name, bad) in [
            ("WARDEON_HUB_WORKERS", ["0", "65", "two", ""]),
            ("WARDEON_HUB_DISK_MIB", ["0", "63", "-1", "5GB"]),
            ("WARDEON_HUB_KEEP_DAYS", ["0", "3651", "1.5", "forever"]),
            ("WARDEON_HUB_CONNECTIONS", ["0", "49", "100001", "all"]),
            ("WARDEON_HUB_CONNECTIONS_EACH", ["0", "9", "100001", "none"]),
        ] {
            for v in bad {
                let e = with(name, v).err().map(|e| e.to_string());
                assert!(
                    e.as_ref().is_some_and(|e| e.contains(name)),
                    "{name}={v:?}: {e:?}"
                );
            }
        }
    }
}
