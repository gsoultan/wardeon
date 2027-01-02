// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The hub's settings, from environment variables. A value that makes no
//! sense stops the hub at start rather than being quietly replaced.

use std::io;
use std::net::SocketAddr;
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};
use std::time::Duration;

use wardeon_update::command;

use crate::countries;
use crate::update::{self, Mode};
use crate::vulnerabilities::Source;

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

/// The lists of known vulnerabilities, made once a day.
const DEFAULT_VULNERABILITIES: &str =
    "https://github.com/gsoultan/wardeon/releases/download/vulnerabilities";

/// The list of every month, which needs no account and asks for a link.
const DEFAULT_COUNTRIES: &str = "https://download.db-ip.com/free/dbip-country-lite-YYYY-MM.csv.gz";

const DEFAULT_TELEGRAM: &str = "https://api.telegram.org";

/// Where devices send their log.
pub const SYSLOG: &str = "WARDEON_HUB_SYSLOG";
pub const SYSLOG_TLS: &str = "WARDEON_HUB_SYSLOG_TLS";
/// Where they send what passes through them.
pub const NETFLOW: &str = "WARDEON_HUB_NETFLOW";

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
    /// `WARDEON_HUB_CHECKS`: a folder of the operator's own checks of how
    /// hosts are set up.
    pub checks: Option<PathBuf>,
    /// `WARDEON_HUB_COMPLIANCE`: a folder of the operator's own frameworks.
    pub compliance: Option<PathBuf>,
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
    /// `WARDEON_HUB_SYSLOG`: where it takes the lines of devices that speak
    /// syslog, over UDP and TCP. Nowhere unless it is set.
    pub syslog: Option<String>,
    /// `WARDEON_HUB_SYSLOG_TLS`: where it takes them over TLS, and with
    /// what: the hub's own certificate, or the one in
    /// `WARDEON_HUB_SYSLOG_TLS_CERT` and `WARDEON_HUB_SYSLOG_TLS_KEY`.
    pub syslog_tls: Option<(String, TlsFiles)>,
    /// `WARDEON_HUB_NETFLOW`: where it takes what devices say of the
    /// connections they see, as NetFlow or IPFIX over UDP. Nowhere unless it
    /// is set.
    pub netflow: Option<String>,
    /// `WARDEON_HUB_S3`: where buckets with the logs of AWS are, if that is
    /// not Amazon's own address for their region.
    pub s3: Option<String>,
    /// `WARDEON_HUB_TELEGRAM`: where Telegram's bot API answers, for those
    /// who run a server of their own for it.
    pub telegram: String,
    /// `WARDEON_HUB_VULNERABILITIES`: whether it looks for what is known to
    /// be wrong with what is installed on the hosts, and where the lists are
    /// from.
    pub vulnerabilities: Source,
    /// `WARDEON_HUB_COUNTRIES`: whether it says in which country an address
    /// is, and where the list for that is from.
    pub countries: countries::Source,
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
        let wrong = |why: String| io::Error::new(io::ErrorKind::InvalidInput, why);
        let pair = |cert: &str, key: &str| match (file(cert), file(key)) {
            (None, None) => Ok(None),
            (Some(cert), Some(key)) => Ok(Some(TlsFiles {
                cert: cert.into(),
                key: key.into(),
            })),
            // Serving without TLS instead would send every password in the
            // clear to somebody who asked for the opposite.
            _ => Err(wrong(format!(
                "{cert} and {key} go together: set both or neither"
            ))),
        };
        let tls = pair("WARDEON_HUB_TLS_CERT", "WARDEON_HUB_TLS_KEY")?;
        // With Gateon in front the hub itself speaks no TLS, and the devices
        // still can.
        let of_syslog = pair("WARDEON_HUB_SYSLOG_TLS_CERT", "WARDEON_HUB_SYSLOG_TLS_KEY")?;
        let syslog_tls = match (listener(file(SYSLOG_TLS), SYSLOG_TLS)?, &of_syslog, &tls) {
            (None, None, _) => None,
            (Some(at), Some(t), _) | (Some(at), None, Some(t)) => Some((at, t.clone())),
            (Some(_), None, None) => {
                return Err(wrong(format!(
                    "{SYSLOG_TLS} needs a certificate: set WARDEON_HUB_SYSLOG_TLS_CERT and \
                     WARDEON_HUB_SYSLOG_TLS_KEY"
                )));
            }
            (None, Some(_), _) => {
                return Err(wrong(format!(
                    "WARDEON_HUB_SYSLOG_TLS_CERT is of no use without {SYSLOG_TLS}"
                )));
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
        let on_the_web = |v: &str| ["https://", "http://"].iter().any(|s| v.starts_with(s));
        let address = |name: &str, default: &str| {
            let v = file(name).unwrap_or_else(|| default.to_owned());
            let v = v.trim().trim_end_matches('/');
            if on_the_web(v) {
                return Ok(v.to_owned());
            }
            let why = format!("{name} must begin with https:// or http://, got {v:?}");
            Err(io::Error::new(io::ErrorKind::InvalidInput, why))
        };
        let vulnerabilities = file("WARDEON_HUB_VULNERABILITIES");
        let vulnerabilities = match vulnerabilities.as_deref().map(str::trim) {
            None | Some("on") => Source::Web(DEFAULT_VULNERABILITIES.to_owned()),
            Some("off") => Source::Off,
            Some(v) if on_the_web(v) => Source::Web(v.trim_end_matches('/').to_owned()),
            Some(v) if Path::new(v).is_absolute() => Source::Folder(v.into()),
            Some(v) => {
                return Err(wrong(format!(
                    "WARDEON_HUB_VULNERABILITIES must be on, off, an address that begins with \
                     https:// or http://, or a folder that begins with /, got {v:?}"
                )));
            }
        };
        let from = file("WARDEON_HUB_COUNTRIES");
        let countries = match from.as_deref().map(str::trim) {
            None | Some("on") => countries::Source::Web(DEFAULT_COUNTRIES.to_owned()),
            Some("off") => countries::Source::Off,
            Some(v) if on_the_web(v) => countries::Source::Web(v.to_owned()),
            Some(v) if Path::new(v).is_absolute() => countries::Source::File(v.into()),
            Some(v) => {
                return Err(wrong(format!(
                    "WARDEON_HUB_COUNTRIES must be on, off, an address that begins with \
                     https:// or http://, or a file that begins with /, got {v:?}"
                )));
            }
        };
        Ok(Settings {
            countries,
            listen: var("WARDEON_HUB_LISTEN").unwrap_or_else(|| DEFAULT_LISTEN.to_owned()),
            workers: usize::try_from(workers).unwrap_or(1),
            data: var("WARDEON_HUB_DATA").map_or_else(|| DEFAULT_DATA.into(), PathBuf::from),
            disk_bytes: mib * 1024 * 1024,
            keep: Duration::from_secs(days * 24 * 3600),
            rules: file("WARDEON_HUB_RULES").map(PathBuf::from),
            checks: file("WARDEON_HUB_CHECKS").map(PathBuf::from),
            compliance: file("WARDEON_HUB_COMPLIANCE").map(PathBuf::from),
            tls,
            connections: usize::try_from(all).unwrap_or(usize::MAX),
            connections_each: usize::try_from(each).unwrap_or(usize::MAX),
            updates,
            updates_from: address("WARDEON_HUB_UPDATES_FROM", DEFAULT_UPDATES_FROM)?,
            update_dir: file(command::FOLDER).map(PathBuf::from),
            update_report: file("WARDEON_UPDATE_REPORT")
                .map_or_else(|| command::report_of(update::HUB), PathBuf::from),
            syslog: listener(file(SYSLOG), SYSLOG)?,
            syslog_tls,
            netflow: listener(file(NETFLOW), NETFLOW)?,
            s3: match file("WARDEON_HUB_S3") {
                Some(_) => Some(address("WARDEON_HUB_S3", "")?),
                None => None,
            },
            telegram: address("WARDEON_HUB_TELEGRAM", DEFAULT_TELEGRAM)?,
            vulnerabilities,
        })
    }
}

/// `at` as an address of this host and a port, which the setting `name` is.
fn listener(at: Option<String>, name: &str) -> io::Result<Option<String>> {
    let Some(at) = at.map(|a| a.trim().to_owned()) else {
        return Ok(None);
    };
    if at.parse::<SocketAddr>().is_ok_and(|a| a.port() != 0) {
        return Ok(Some(at));
    }
    let why = format!("{name} must be an address and a port, such as 0.0.0.0:514, got {at:?}");
    Err(io::Error::new(io::ErrorKind::InvalidInput, why))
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
        let both = Settings::read(|n| {
            n.starts_with("WARDEON_HUB_TLS")
                .then(|| "/etc/x.pem".to_owned())
        });
        assert!(both.is_ok_and(|s| s.tls.is_some()));
    }

    #[test]
    fn devices_are_listened_to_where_somebody_said_so() {
        let of = |all: &'static [(&str, &str)]| {
            let s = Settings::read(|n| {
                let found = all.iter().find(|(name, _)| *name == n);
                found.map(|(_, v)| (*v).to_owned())
            });
            let tls = |s: Settings| s.syslog_tls.map(|(at, t)| (at, t.cert, t.key));
            s.map(|s| (s.syslog.clone(), tls(s)))
                .map_err(|e| e.to_string())
        };
        let cert = |at: &str, name: &str| {
            let file = |end: &str| PathBuf::from(format!("/{name}.{end}"));
            Some((at.to_owned(), file("crt"), file("key")))
        };
        assert_eq!(of(&[(SYSLOG, " ")]), Ok((None, None)));
        let at = with(NETFLOW, " 0.0.0.0:2055").map(|s| s.netflow).ok();
        assert_eq!(at, Some(Some("0.0.0.0:2055".to_owned())));
        let wrong = with(NETFLOW, "2055").err().map(|e| e.to_string());
        assert!(wrong.is_some_and(|e| e.starts_with(NETFLOW)));
        let udp = Some("[::]:514".to_owned());
        assert_eq!(of(&[(SYSLOG, " [::]:514 ")]), Ok((udp, None)));
        const OWN: [(&str, &str); 2] = [
            ("WARDEON_HUB_TLS_CERT", "/hub.crt"),
            ("WARDEON_HUB_TLS_KEY", "/hub.key"),
        ];
        const ITS: [(&str, &str); 2] = [
            ("WARDEON_HUB_SYSLOG_TLS_CERT", "/log.crt"),
            ("WARDEON_HUB_SYSLOG_TLS_KEY", "/log.key"),
        ];
        const AT: (&str, &str) = (SYSLOG_TLS, "0.0.0.0:6514");
        let (at, [a, b], [c, d]) = (AT.1, OWN, ITS);
        for (given, want) in [
            (&[AT, a, b][..], "hub"),
            (&[AT, c, d], "log"),
            (&[AT, a, b, c, d], "log"),
        ] {
            let given: &'static [_] = given.to_vec().leak();
            assert_eq!(of(given), Ok((None, cert(at, want))));
        }
        for (given, word) in [
            (&[AT][..], "needs a certificate"),
            (&[AT, a, b, c], "both or neither"),
            (&[a, b, c, d], "of no use without"),
            (&[(SYSLOG, "514")], "such as 0.0.0.0:514"),
            (&[(SYSLOG, "0.0.0.0:0")], "such as 0.0.0.0:514"),
            (&[(SYSLOG, "localhost:514")], "such as 0.0.0.0:514"),
            (&[(SYSLOG_TLS, "yes"), a, b], SYSLOG_TLS),
        ] {
            let given: &'static [_] = given.to_vec().leak();
            let e = of(given).err().unwrap_or_default();
            assert!(e.contains(word), "{given:?}: {e}");
        }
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
    fn lists_of_vulnerabilities_are_from_the_web_or_a_folder() {
        const NAME: &str = "WARDEON_HUB_VULNERABILITIES";
        let of = |v| with(NAME, v).map(|s| s.vulnerabilities).ok();
        let web = |v: &str| Some(Source::Web(v.to_owned()));
        assert_eq!(of(""), web(DEFAULT_VULNERABILITIES));
        assert_eq!(of("on"), of(""));
        assert_eq!(of(" off "), Some(Source::Off));
        let (mirror, folder) = ("http://mirror.example/v", "/srv/vulnerabilities");
        assert_eq!(of("http://mirror.example/v/"), web(mirror));
        assert_eq!(of(folder), Some(Source::Folder(folder.into())));
        for bad in ["yes", "srv/vulnerabilities", "ftp://mirror.example"] {
            let e = with(NAME, bad).err().map(|e| e.to_string());
            assert!(e.is_some_and(|e| e.contains(NAME)), "{bad}");
        }
    }

    #[test]
    fn the_list_of_countries_is_from_the_web_or_a_file() {
        const NAME: &str = "WARDEON_HUB_COUNTRIES";
        use countries::Source;
        let of = |v| with(NAME, v).map(|s| s.countries).ok();
        assert_eq!(of("on"), Some(Source::Web(DEFAULT_COUNTRIES.to_owned())));
        assert_eq!(of(" off "), Some(Source::Off));
        let (mirror, file) = ("http://mirror.example/YYYY-MM.gz", "/srv/list-YYYY-MM.csv");
        assert_eq!(of(mirror), Some(Source::Web(mirror.to_owned())));
        assert_eq!(of(file), Some(Source::File(file.into())));
        for bad in ["yes", "srv/list.csv", "ftp://mirror.example"] {
            let e = with(NAME, bad).err().map(|e| e.to_string());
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
