// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Reads the systemd journal through `journalctl --output=export`.
//!
//! The export format is documented and stable (systemd's "Journal Export
//! Format"): one `NAME=value` line per field, or for a value holding
//! newlines or binary data, the name on its own line, its length as eight
//! little-endian bytes, the data and a newline; an empty line ends an
//! entry. Reading it needs no libsystemd and no C, and the agent stays one
//! static binary.
//!
//! Each entry is read field by field into one reused [`Event`], through one
//! reused line buffer, so reading allocates nothing once warm. A field
//! longer than the line limit is cut and the rest skipped, so a process that
//! logs a huge message cannot grow the agent.

use std::io::{self, BufRead};

use wardeon_core::json::{self, Spare, Value};
use wardeon_core::{Event, Severity, ecs, source};

/// The journal's own field names that become event fields, and their ECS
/// names. Everything else is left out: the journal records dozens of
/// fields per entry and most are noise for detection.
///
/// They say who wrote the entry, not whom it is about: `useradd` runs as
/// root whatever account it adds, so its user is `process.user.id` and
/// `user.id` is left for the message to give.
const FIELDS: [(&[u8], &str); 6] = [
    (b"_HOSTNAME", ecs::HOST_NAME),
    (b"_PID", "process.pid"),
    (b"_EXE", "process.executable"),
    (b"_UID", "process.user.id"),
    (b"_SYSTEMD_UNIT", "systemd.unit"),
    (b"_TRANSPORT", "log.syslog.transport"),
];

/// What Docker says of a container whose output it writes to the journal, if
/// it is told to. Anybody may say the same, and is believed if it is Docker.
const CONTAINER: [(&[u8], &str); 3] = [
    (b"CONTAINER_NAME", ecs::CONTAINER_NAME),
    (b"CONTAINER_ID_FULL", ecs::CONTAINER_ID),
    (b"IMAGE_NAME", ecs::CONTAINER_IMAGE),
];
const DOCKERD_UNIT: &str = "docker.service";

/// What the helper that asks Docker calls itself, and its unit. Anybody may
/// write to the journal under the first. The second is from the journal.
const DOCKER: &str = "wardeon-docker";
const DOCKER_UNIT: &str = "wardeon-agent-containers.service";

/// Reads export-format entries from `input`.
pub struct Reader<R> {
    input: R,
    line: Vec<u8>,
    max: usize,
    event: Event,
    cursor: String,
    /// `_COMM`, used as the source when an entry has no `SYSLOG_IDENTIFIER`.
    comm: String,
    has_identifier: bool,
    fields_seen: bool,
    spare: Spare,
    kept: String,
}

impl<R: BufRead> Reader<R> {
    /// Reads from `input`, cutting any field (name, `=` and value) to `max`
    /// bytes, into events
    /// built with `limits`.
    pub fn new(input: R, max: usize, limits: wardeon_core::Limits) -> Reader<R> {
        Reader {
            input,
            line: Vec::with_capacity(max + 1),
            max,
            event: Event::new(0, "journald", limits),
            cursor: String::new(),
            comm: String::new(),
            has_identifier: false,
            fields_seen: false,
            spare: Spare::default(),
            kept: String::new(),
        }
    }

    /// Reads the next entry. Returns `None` at the end of the input, else
    /// the entry as an event and its cursor (where to resume after it).
    ///
    /// # Errors
    /// If reading fails, or the input is not in the export format.
    pub fn next_entry(&mut self) -> io::Result<Option<(&Event, &str)>> {
        self.event.reset(0, "journald");
        self.cursor.clear();
        self.comm.clear();
        self.has_identifier = false;
        self.fields_seen = false;
        loop {
            let (n, cut) = read_line(&mut self.input, &mut self.line, self.max)?;
            if n == 0 {
                // End of input: an entry cut off mid-way is not handed out,
                // since its cursor was never seen and it would be read again.
                return Ok(None);
            }
            if self.line.is_empty() {
                if !self.fields_seen {
                    continue;
                }
                if !self.has_identifier && !self.comm.is_empty() {
                    self.event.set_source(source::allowed(&self.comm));
                }
                if self.event.source() == DOCKER
                    && self.event.field("systemd.unit") == Some(DOCKER_UNIT)
                {
                    self.docker();
                } else if CONTAINER.iter().any(|(_, n)| self.event.field(n).is_some()) {
                    self.container();
                }
                return Ok(Some((&self.event, &self.cursor)));
            }
            self.fields_seen = true;
            match self.line.iter().position(|&b| b == b'=') {
                Some(eq) => {
                    let (name, value) = self.line.split_at(eq);
                    let value = value.get(1..).unwrap_or_default();
                    apply(
                        &mut self.event,
                        &mut self.cursor,
                        &mut self.comm,
                        &mut self.has_identifier,
                        name,
                        value,
                        cut,
                    );
                }
                None => self.binary_field()?,
            }
        }
    }

    /// Makes the entry what a container wrote, and not Docker.
    fn container(&mut self) {
        let Reader { event, kept, .. } = self;
        kept.clear();
        if event.field("systemd.unit") == Some(DOCKERD_UNIT) {
            kept.push_str(event.field(ecs::CONTAINER_NAME).unwrap_or(""));
        }
        let (own, name): (&[_], _) = if kept.is_empty() {
            (&CONTAINER, None)
        } else {
            (&FIELDS, Some(kept))
        };
        for (_, field) in own {
            if *field != ecs::HOST_NAME {
                event.remove_field(field);
            }
        }
        if let Some(name) = name {
            event.set_source(source::allowed(name));
        }
    }

    /// Makes the entry what the helper says in it. It is not about the helper.
    fn docker(&mut self) {
        let Reader {
            event, spare, kept, ..
        } = self;
        kept.clear();
        kept.push_str(event.message());
        // What it has to say for itself is no object, and stays as it is.
        if !kept.starts_with('{') {
            return;
        }
        for (_, name) in &FIELDS {
            if *name != ecs::HOST_NAME {
                event.remove_field(name);
            }
        }
        event.set_source(source::DOCKER);
        let whole = json::object(kept, true, spare, |name, value| match (name, value) {
            ("message", Value::Text(t)) => drop(event.set_message(t)),
            ("@timestamp", Value::Number(n)) => {
                if let Ok(n) = n.parse() {
                    event.set_time_unix_nanos(n);
                }
            }
            (_, Value::Text(t)) => drop(event.push_field(name, t)),
            _ => {}
        });
        if whole.is_err() {
            event.add_lost(1);
        }
    }

    /// Reads a field written in the binary form: the name is in `line`.
    fn binary_field(&mut self) -> io::Result<()> {
        let mut len = [0u8; 8];
        self.input.read_exact(&mut len)?;
        let len = u64::from_le_bytes(len);
        // The name is copied to the stack-free tail of the line buffer's
        // first bytes; names are short (the journal caps them at 64).
        let name_len = self.line.len().min(64);
        let mut name = [0u8; 64];
        if let (Some(dst), Some(src)) = (name.get_mut(..name_len), self.line.get(..name_len)) {
            dst.copy_from_slice(src);
        }
        self.line.clear();
        let keep = usize::try_from(len).unwrap_or(usize::MAX).min(self.max);
        let mut left = len;
        while left > 0 {
            let chunk = self.input.fill_buf()?;
            if chunk.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "journal entry cut off",
                ));
            }
            let take = chunk.len().min(usize::try_from(left).unwrap_or(usize::MAX));
            let room = keep.saturating_sub(self.line.len()).min(take);
            if let Some(part) = chunk.get(..room) {
                self.line.extend_from_slice(part);
            }
            self.input.consume(take);
            left -= take as u64;
        }
        let mut nl = [0u8; 1];
        self.input.read_exact(&mut nl)?;
        let name = name.get(..name_len).unwrap_or_default();
        let cut = len > keep as u64;
        apply(
            &mut self.event,
            &mut self.cursor,
            &mut self.comm,
            &mut self.has_identifier,
            name,
            &self.line,
            cut,
        );
        Ok(())
    }
}

/// Reads one line into `line` without its newline, keeping at most `max`
/// bytes and skipping the rest. Returns the bytes consumed (0 at the end of
/// the input) and whether the line was cut.
fn read_line(
    input: &mut impl BufRead,
    line: &mut Vec<u8>,
    max: usize,
) -> io::Result<(usize, bool)> {
    line.clear();
    let mut consumed = 0;
    let mut cut = false;
    loop {
        let chunk = input.fill_buf()?;
        if chunk.is_empty() {
            return Ok((consumed, cut));
        }
        let (take, done) = match chunk.iter().position(|&b| b == b'\n') {
            Some(nl) => (nl, true),
            None => (chunk.len(), false),
        };
        let room = max.saturating_sub(line.len()).min(take);
        if let Some(part) = chunk.get(..room) {
            line.extend_from_slice(part);
        }
        cut |= room < take;
        let used = if done { take + 1 } else { take };
        input.consume(used);
        consumed += used;
        if done {
            return Ok((consumed, cut));
        }
    }
}

/// Applies one journal field to the event being built.
fn apply(
    event: &mut Event,
    cursor: &mut String,
    comm: &mut String,
    has_identifier: &mut bool,
    name: &[u8],
    value: &[u8],
    cut: bool,
) {
    if cut {
        event.add_lost(1);
    }
    if name == b"MESSAGE" {
        event.set_message_bytes(value);
        return;
    }
    // The other values are usually UTF-8, but nothing enforces it; one that
    // is not is replaced rather than the field dropped.
    let text = std::str::from_utf8(value).unwrap_or("\u{fffd}");
    match name {
        b"__CURSOR" => {
            cursor.clear();
            cursor.push_str(text);
        }
        b"__REALTIME_TIMESTAMP" => {
            let micros = text.parse::<i64>().unwrap_or(0);
            event.set_time_unix_nanos(micros.saturating_mul(1000));
        }
        b"SYSLOG_IDENTIFIER" => {
            *has_identifier = true;
            event.set_source(source::allowed(text));
        }
        b"_COMM" => {
            comm.clear();
            comm.push_str(text);
        }
        b"PRIORITY" => event.set_severity(match text {
            "0" | "1" | "2" => Severity::Critical,
            "3" => Severity::High,
            "4" => Severity::Medium,
            "5" => Severity::Low,
            _ => Severity::Info,
        }),
        _ => {
            if let Some((_, ecs_name)) = FIELDS.iter().chain(&CONTAINER).find(|(n, _)| *n == name) {
                event.push_field(ecs_name, text);
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use super::*;
    use wardeon_core::Limits;

    fn sample() -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(
            b"__CURSOR=s=abc;i=1\n__REALTIME_TIMESTAMP=1767000000000001\nPRIORITY=3\n\
              _HOSTNAME=web-01\nSYSLOG_IDENTIFIER=sshd\n_PID=812\n_COMM=sshd\n\
              MESSAGE=Failed password for root from 203.0.113.7 port 52144 ssh2\n\n",
        );
        // A second entry whose message has a newline, so it is binary.
        v.extend_from_slice(b"__CURSOR=s=abc;i=2\n_COMM=kernel-ish\nMESSAGE\n");
        let msg = b"line one\nline two";
        v.extend_from_slice(&(msg.len() as u64).to_le_bytes());
        v.extend_from_slice(msg);
        v.extend_from_slice(b"\n\n");
        v
    }

    #[test]
    fn entries_become_events_with_their_cursors() {
        let input = sample();
        let mut r = Reader::new(&input[..], 4096, Limits::DEFAULT);
        let Ok(Some((e, cursor))) = r.next_entry() else {
            panic!("no entry")
        };
        assert_eq!(cursor, "s=abc;i=1");
        assert_eq!(e.time_unix_nanos(), 1_767_000_000_000_001_000);
        assert_eq!(e.source(), "sshd");
        assert_eq!(e.severity(), Severity::High);
        assert_eq!(e.field(ecs::HOST_NAME), Some("web-01"));
        assert_eq!(e.field("process.pid"), Some("812"));
        assert!(e.message().starts_with("Failed password"));
        let Ok(Some((e, cursor))) = r.next_entry() else {
            panic!("no second entry")
        };
        assert_eq!(cursor, "s=abc;i=2");
        assert_eq!(e.message(), "line one\nline two");
        assert_eq!(e.source(), "kernel-ish", "falls back to _COMM");
        assert!(matches!(r.next_entry(), Ok(None)));
    }

    /// Seen on a real host: each new account was said to be root's, for
    /// the user that ran `useradd` was taken for the one it added.
    #[test]
    fn who_wrote_an_entry_is_not_whom_it_is_about() {
        let input = b"__CURSOR=c1\nSYSLOG_IDENTIFIER=useradd\n_UID=0\n\
                      MESSAGE=new user: name=eve, UID=1001, GID=1001, home=/home/eve\n\n";
        let mut r = Reader::new(&input[..], 4096, Limits::DEFAULT);
        let Ok(Some((e, _))) = r.next_entry() else {
            panic!("no entry")
        };
        assert_eq!(e.field("user.id"), None);
        assert_eq!(e.field("process.user.id"), Some("0"));
    }

    fn docker(unit: &str, message: &str) -> Event {
        let text = format!(
            "__CURSOR=c1\n__REALTIME_TIMESTAMP=5\n_HOSTNAME=web-01\n_UID=0\n_PID=9\n\
             SYSLOG_IDENTIFIER=wardeon-docker\n_SYSTEMD_UNIT={unit}\n\
             _EXE=/usr/bin/wardeon-agent\nMESSAGE={message}\n\n"
        );
        let mut r = Reader::new(text.as_bytes(), 4096, Limits::DEFAULT);
        match r.next_entry() {
            Ok(Some((e, _))) => e.clone(),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn what_the_helper_says_of_docker_is_about_docker() {
        let said = r#"{"message":"In container \"a\" was run: id","event.action":"exec_start","container.name":"a","@timestamp":1798874037637917339}"#;
        let e = docker("wardeon-agent-containers.service", said);
        assert_eq!(e.source(), source::DOCKER);
        assert_eq!(e.message(), r#"In container "a" was run: id"#);
        assert_eq!(e.time_unix_nanos(), 1_798_874_037_637_917_339);
        let fields: Vec<_> = e.fields().collect();
        let want = [
            ("host.name", "web-01"),
            ("event.action", "exec_start"),
            ("container.name", "a"),
        ];
        assert_eq!(fields, want, "nothing of the helper itself");
        assert_eq!(e.lost(), 0);
        // One that is cut says what is left of it, and that it was cut.
        let cut = docker("wardeon-agent-containers.service", &said[..90]);
        assert_eq!(cut.source(), source::DOCKER);
        assert_eq!(
            (cut.field("event.action"), cut.lost()),
            (Some("exec_start"), 1)
        );
        // And what it has to say for itself is from a program like others.
        let own = docker(
            "wardeon-agent-containers.service",
            "wardeon-agent: no Docker",
        );
        assert_eq!(own.source(), "wardeon-docker");
        assert_eq!(own.field("process.pid"), Some("9"));
    }

    /// Anybody may call themselves that in the journal.
    #[test]
    fn nobody_else_says_what_docker_does() {
        for unit in [
            "user@1000.service",
            "",
            "wardeon-agent-containers.service.d",
        ] {
            let e = docker(unit, r#"{"message":"m","event.action":"start"}"#);
            assert_eq!(e.source(), "wardeon-docker");
            assert_eq!(e.field("event.action"), None);
        }
    }

    /// With its `journald` log driver Docker writes for the container.
    #[test]
    fn what_a_container_writes_to_the_journal_is_its_own() {
        let of = |unit: &str| {
            let text = format!(
                "__CURSOR=c1\n__REALTIME_TIMESTAMP=5\n_HOSTNAME=web-01\n_UID=0\n_PID=9\n\
                 CONTAINER_ID_FULL=7db2\nCONTAINER_NAME=shop\nIMAGE_NAME=shop:4\n\
                 SYSLOG_IDENTIFIER=7db214202aee\n_SYSTEMD_UNIT={unit}\nMESSAGE=hi\n\n"
            );
            let mut r = Reader::new(text.as_bytes(), 4096, Limits::DEFAULT);
            r.next_entry().ok().flatten().map(|(e, _)| e.clone())
        };
        let e = of("docker.service").unwrap_or_else(|| panic!());
        assert_eq!((e.source(), e.message()), ("shop", "hi"));
        let want = [
            ("host.name", "web-01"),
            ("container.id", "7db2"),
            ("container.name", "shop"),
            ("container.image.name", "shop:4"),
        ];
        assert_eq!(e.fields().collect::<Vec<_>>(), want);
        // Anybody else is no container for saying so.
        let e = of("user@1000.service").unwrap_or_else(|| panic!());
        assert_eq!(e.source(), "7db214202aee");
        assert_eq!(e.field("container.name"), None);
        assert_eq!(e.field("process.pid"), Some("9"));
    }

    /// Whoever gets a byte that is no UTF-8 into what a program logs would
    /// otherwise hide the rest of it, or all of it.
    #[test]
    fn a_byte_that_is_no_text_does_not_hide_the_message() {
        let input = b"__CURSOR=c1\nMESSAGE=login of \xff failed from 203.0.113.7\n\n";
        let mut r = Reader::new(&input[..], 4096, Limits::DEFAULT);
        let Ok(Some((e, _))) = r.next_entry() else {
            panic!("no entry")
        };
        assert_eq!(e.message(), "login of \u{fffd} failed from 203.0.113.7");
        assert_eq!(e.lost(), 1);
    }

    #[test]
    fn huge_values_are_cut_and_counted_not_held() {
        let mut v = b"__CURSOR=c1\nMESSAGE=".to_vec();
        v.extend(std::iter::repeat_n(b'x', 1_000_000));
        v.extend_from_slice(b"\nBIG\n");
        v.extend_from_slice(&(2_000_000u64).to_le_bytes());
        v.extend(std::iter::repeat_n(b'y', 2_000_000));
        v.extend_from_slice(b"\n\n");
        let mut r = Reader::new(&v[..], 4096, Limits::DEFAULT);
        let Ok(Some((e, cursor))) = r.next_entry() else {
            panic!("no entry")
        };
        assert_eq!(cursor, "c1");
        assert_eq!(e.message().len(), 4096 - "MESSAGE=".len());
        assert_eq!(e.lost(), 2);
        assert!(
            r.line.capacity() <= 8192,
            "line buffer grew to {}",
            r.line.capacity()
        );
    }

    #[test]
    fn an_entry_cut_off_at_the_end_is_not_handed_out() {
        let input = b"__CURSOR=c1\nMESSAGE=hi\n";
        let mut r = Reader::new(&input[..], 4096, Limits::DEFAULT);
        assert!(matches!(r.next_entry(), Ok(None)));
    }

    #[test]
    fn garbage_is_an_error_or_skipped_never_a_panic() {
        let good = sample();
        for cut in 0..good.len() {
            let mut r = Reader::new(good.get(..cut).unwrap_or_default(), 64, Limits::DEFAULT);
            for _ in 0..4 {
                if !matches!(r.next_entry(), Ok(Some(_))) {
                    break;
                }
            }
        }
        let bad = b"NAME\n\xff\xff\xff\xff\xff\xff\xff\xff";
        let mut r = Reader::new(&bad[..], 64, Limits::DEFAULT);
        assert!(r.next_entry().is_err());
    }
}
