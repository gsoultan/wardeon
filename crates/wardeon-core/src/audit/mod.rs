// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Turns what Linux's audit service writes into events.
//!
//! The kernel tells of one thing in several records, each a line of its own:
//! the call, the arguments, the folder, the files. [`Reader`] puts those of
//! one number together again into one event, which says who ran what, and as
//! whom, in the fields such things have in all of Wardeon.
//!
//! Lines of different events may be mixed, and nothing says which line of one
//! is its last. So an event is done when its `PROCTITLE` is here, which the
//! kernel writes last, when many lines of others came since, or when its
//! reader says that nothing more came.
//!
//! What a program chose itself, such as its arguments, comes in quotes or, if
//! there is anything odd in it, as hexadecimal digits, so it cannot pass for
//! another field. This is ordinary code with nothing of Linux in it, so it is
//! tested on every system. Once warm, it allocates nothing.

mod calls;
#[cfg(test)]
mod tests;

use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::event::cut_to;
use crate::{Event, Limits, Severity, ecs, source};

/// Before the names of what an event has of its own.
pub const DATA: &str = "auditd.data.";
/// What kinds of records an event was made of.
pub const TYPE: &str = "auditd.message_type";
/// Who logged in, whoever they have become since.
pub const LOGIN_ID: &str = "user.audit.id";
/// The same by name.
pub const LOGIN_NAME: &str = "user.audit.name";

/// Events of which some lines are here and some may not be.
const MAX_OPEN: usize = 16;
/// How many lines of others may come before an event counts as done.
const MAX_BETWEEN: u32 = 256;
/// Arguments with a field each. All of them are in the command line.
const MAX_ARGUMENTS: u32 = 12;
/// The longest value made from digits, in bytes: as long as a field's.
const MAX_VALUE: usize = 4096;
/// Who has not logged in.
const UNSET: [&str; 4] = ["4294967295", "-1", "unset", "(none)"];

/// What is in every record and says nothing, or is there for the kernel.
const LEFT_OUT: &[&str] = &[
    "arch",
    "items",
    "gid",
    "suid",
    "fsuid",
    "egid",
    "sgid",
    "fsgid",
    "subj",
    "inode",
    "dev",
    "ouid",
    "ogid",
    "rdev",
    "cap_fp",
    "cap_fi",
    "cap_fe",
    "cap_fver",
    "cap_frootid",
    "item",
    "argc",
    "ver",
    "grantors",
    "obj",
    "oauid",
    "oses",
    "pid",
    "ses",
];

/// An event of which lines are still to come.
struct Open {
    /// The time and the number, as text; nothing if this place is free.
    id: String,
    /// How many lines of others came since its last one.
    since: u32,
    event: Event,
    /// The command line, of an event about one.
    command: String,
    /// The number of the argument read last, for one in several parts.
    argument: u32,
    /// Whether it is one of those nobody wants.
    skipped: bool,
    /// Its first record, and what is in it.
    first: String,
    text: String,
    /// Whether a program called the kernel for it.
    called: bool,
}

/// Reads lines, one after another.
pub struct Reader {
    host: String,
    skip: Vec<String>,
    open: Vec<Open>,
    value: String,
    bytes: Vec<u8>,
    name: String,
}

/// A record that was taken apart.
struct Record<'a> {
    kind: &'a str,
    id: &'a str,
    nanos: i64,
    /// What the kernel or a program says.
    said: &'a str,
    /// The same numbers as names, which the audit service adds.
    names: &'a str,
}

impl Reader {
    /// A reader for the log of `host`, whose events keep to `limits`. Events
    /// with a record of a kind in `skip` are left out; `CRED_*` stands for
    /// all that begin so.
    #[must_use]
    pub fn new(host: &str, skip: &[String], limits: Limits) -> Reader {
        let open = || Open {
            id: String::new(),
            since: 0,
            event: Event::new(0, source::AUDIT, limits),
            command: String::new(),
            argument: 0,
            skipped: false,
            first: String::new(),
            text: String::new(),
            called: false,
        };
        Reader {
            host: host.to_owned(),
            skip: skip.to_vec(),
            open: std::iter::repeat_with(open).take(MAX_OPEN).collect(),
            value: String::new(),
            bytes: Vec::new(),
            name: String::new(),
        }
    }

    /// Whether lines of an event are here that is not done.
    #[must_use]
    pub fn is_open(&self) -> bool {
        self.open.iter().any(|o| !o.id.is_empty())
    }

    /// Takes the next line, `cut` if it is not whole, and hands on the events
    /// that are done.
    pub fn line(&mut self, line: &[u8], cut: bool, mut done: impl FnMut(&Event)) {
        // The service writes nothing else; whoever else writes there gains
        // nothing by it.
        let text = match std::str::from_utf8(line) {
            Ok(t) => t,
            Err(e) => line
                .get(..e.valid_up_to())
                .and_then(|l| std::str::from_utf8(l).ok())
                .unwrap_or_default(),
        };
        let Some(record) = record(text) else { return };
        let at = self.place(&record, &mut done);
        let Reader {
            open,
            skip,
            value,
            bytes,
            name,
            ..
        } = self;
        let Some(o) = open.get_mut(at) else { return };
        o.since = 0;
        o.skipped |= skip.iter().any(|s| matches(s, record.kind));
        if cut || text.len() < line.len() {
            o.event.add_lost(1);
        }
        if !o.skipped {
            o.take(&record, &mut Buffers { value, bytes, name });
        }
        // One of a program stands alone, and so does one that ends an event.
        let alone = || Pairs(record.said).any(|(k, _)| k == "msg");
        if matches!(record.kind, "PROCTITLE" | "EOE") || alone() {
            o.finish(&mut done);
        }
        for o in open.iter_mut().filter(|o| !o.id.is_empty()) {
            o.since += 1;
            if o.since > MAX_BETWEEN {
                o.finish(&mut done);
            }
        }
    }

    /// Hands on what is here: nothing more came for a while, or will.
    pub fn flush(&mut self, mut done: impl FnMut(&Event)) {
        while let Some(o) = self.oldest() {
            o.finish(&mut done);
        }
    }

    fn oldest(&mut self) -> Option<&mut Open> {
        let all = self.open.iter_mut().filter(|o| !o.id.is_empty());
        all.max_by_key(|o| o.since)
    }

    /// Where the event of `record` is, or is put.
    fn place(&mut self, record: &Record<'_>, done: &mut impl FnMut(&Event)) -> usize {
        if let Some(at) = self.open.iter().position(|o| o.id == record.id) {
            return at;
        }
        if self.open.iter().all(|o| !o.id.is_empty())
            && let Some(o) = self.oldest()
        {
            o.finish(done);
        }
        let at = self.open.iter().position(|o| o.id.is_empty()).unwrap_or(0);
        if let Some(o) = self.open.get_mut(at) {
            o.begin(record, &self.host);
        }
        at
    }
}

/// What a value is read into.
struct Buffers<'a> {
    value: &'a mut String,
    bytes: &'a mut Vec<u8>,
    name: &'a mut String,
}

impl Open {
    fn begin(&mut self, r: &Record<'_>, host: &str) {
        self.id.clear();
        self.id.push_str(r.id);
        self.event.reset(r.nanos, source::AUDIT);
        self.event.push_field(ecs::HOST_NAME, host);
        self.command.clear();
        self.argument = 0;
        self.skipped = false;
        self.called = false;
        self.first.clear();
        self.first.push_str(r.kind);
        self.text.clear();
        // Longer than any the kernel writes, but for arguments.
        let text = r.said.trim();
        self.text.push_str(cut_to(text, MAX_VALUE).0);
    }

    /// Adds what is in `r`.
    fn take(&mut self, r: &Record<'_>, b: &mut Buffers<'_>) {
        // The folder and the title are in fields of their own, always.
        if !matches!(r.kind, "CWD" | "PROCTITLE" | "EOE")
            && self.event.fields().all(|(n, v)| n != TYPE || v != r.kind)
        {
            self.event.push_field(TYPE, r.kind);
        }
        match r.kind {
            "SYSCALL" => self.call(r, b),
            "EXECVE" => self.arguments(r.said, b),
            "PROCTITLE" => {
                if self.command.is_empty() && !self.called {
                    return;
                }
                if self.command.is_empty()
                    && let Some(title) = value(r.said, "proctitle")
                {
                    plain(title, b);
                    self.event.push_field("process.title", b.value);
                }
            }
            "PATH" => self.path(r.said, b),
            "SOCKADDR" => self.address(r.said),
            "OBJ_PID" => {
                for (from, to) in [
                    ("opid", "process.target.pid"),
                    ("ocomm", "process.target.name"),
                ] {
                    if let Some(v) = value(r.said, from) {
                        plain(v, b);
                        self.event.push_field(to, b.value);
                    }
                }
            }
            _ => self.other(r, b),
        }
    }

    /// The call itself, and who made it.
    fn call(&mut self, r: &Record<'_>, b: &mut Buffers<'_>) {
        self.called = true;
        let number = value(r.said, "syscall").unwrap_or_default();
        let arch = value(r.said, "arch").unwrap_or_default();
        let name = value(r.names, "SYSCALL").or_else(|| calls::name(arch, number));
        let name = name.unwrap_or(number);
        let action = match name {
            "execve" | "execveat" => "executed",
            "connect" => "connected",
            other => other,
        };
        self.once(ecs::EVENT_ACTION, action);
        self.event.push_field("auditd.data.syscall", name);
        self.outcome(value(r.said, "success") == Some("yes"));
        let runs = action == "executed";
        self.who(r);
        for (k, v) in Pairs(r.said) {
            match k {
                "syscall" => {}
                // Where in the memory of the program its arguments are.
                "a0" | "a1" | "a2" | "a3" if runs => {}
                // Why it did not work; of one that did it says little.
                "exit" if !v.starts_with('-') => {}
                _ => self.named(k, v, b),
            }
        }
    }

    /// Whose process it is, and who they were when they logged in.
    fn who(&mut self, r: &Record<'_>) {
        let uid = |of: &str| value(r.said, of).filter(|v| !UNSET.contains(v));
        let name = |of: &str| value(r.names, of).filter(|v| !UNSET.contains(v));
        // As whom it acts. A record that is not of a call has the first only.
        let id = uid("euid").or_else(|| uid("uid"));
        let known = name("EUID").or_else(|| name("UID"));
        let root = |id: Option<&str>| (id == Some("0")).then_some("root");
        for (to, v) in [
            (ecs::USER_ID, id),
            (ecs::USER_NAME, known.or_else(|| root(id))),
            (LOGIN_ID, uid("auid")),
            (LOGIN_NAME, name("AUID").or_else(|| root(uid("auid")))),
        ] {
            if let Some(v) = v {
                self.once(to, v);
            }
        }
        if let Some(pid) = value(r.said, "pid") {
            self.once(ecs::PROCESS_PID, pid);
        }
        if let Some(n) = uid("ses") {
            self.once("auditd.session", n);
        }
    }

    /// The arguments of a command, of which one may take several records.
    fn arguments(&mut self, said: &str, b: &mut Buffers<'_>) {
        for (k, v) in Pairs(said) {
            let Some(k) = k.strip_prefix('a') else {
                continue;
            };
            // `a1[2]` is the third part of the second argument, and `a1_len`
            // says how long that is.
            let (number, part) = match k.split_once('[') {
                Some((n, part)) => (n, part.trim_end_matches(']')),
                None => (k, "0"),
            };
            let Ok(number) = number.parse::<u32>() else {
                continue;
            };
            plain(v, b);
            if part == "0" {
                if number > 0 || !self.command.is_empty() {
                    self.add(" ");
                }
                self.argument = number;
                if number < MAX_ARGUMENTS {
                    b.name.clear();
                    let _ = write!(b.name, "{DATA}a{number}");
                    self.event.push_field(b.name, b.value);
                }
            }
            self.add(b.value);
        }
    }

    /// Adds to the command line, as far as there is room.
    fn add(&mut self, text: &str) {
        let room = (MAX_VALUE + 1).saturating_sub(self.command.len());
        self.command.push_str(cut_to(text, room).0);
    }

    /// A file. Of a command that is the program, which is known already.
    fn path(&mut self, said: &str, b: &mut Buffers<'_>) {
        let Some(name) = value(said, "name") else {
            return;
        };
        plain(name, b);
        if b.value.is_empty() {
            return;
        }
        let kind = value(said, "nametype").unwrap_or_default();
        if self.command.is_empty() {
            if kind != "PARENT" {
                self.event.push_field(ecs::FILE_PATH, b.value);
                self.event.push_field("auditd.data.nametype", kind);
            }
        } else if value(said, "item") == Some("0") {
            self.event.push_field("auditd.data.name", b.value);
        }
    }

    /// The address of a connection.
    fn address(&mut self, said: &str) {
        let Some((ip, port)) = value(said, "saddr").and_then(address) else {
            return;
        };
        let (to, number) = match self.event.field(ecs::EVENT_ACTION) {
            Some("connected" | "sendto" | "sendmsg") => {
                (ecs::DESTINATION_IP, ecs::DESTINATION_PORT)
            }
            _ => (ecs::SOURCE_IP, ecs::SOURCE_PORT),
        };
        // The longest of each are 45 and 5.
        let mut text = Text::<48>::default();
        let _ = write!(text, "{ip}");
        self.event.push_field(to, text.as_str());
        text = Text::default();
        let _ = write!(text, "{port}");
        self.event.push_field(number, text.as_str());
    }

    /// Any other record: what a program reported, or what the kernel did.
    fn other(&mut self, r: &Record<'_>, b: &mut Buffers<'_>) {
        self.who(r);
        if matches!(r.kind, "AVC" | "APPARMOR_DENIED")
            && (r.said.contains("denied") || r.said.contains("apparmor=\"DENIED\""))
        {
            self.once(ecs::EVENT_ACTION, "denied");
            self.outcome(false);
        }
        for (k, v) in Pairs(r.said) {
            if k == "msg" {
                for (k, v) in Pairs(v) {
                    self.named(k, v, b);
                }
            } else {
                self.named(k, v, b);
            }
        }
    }

    /// Adds one thing a record says.
    fn named(&mut self, k: &str, v: &str, b: &mut Buffers<'_>) {
        if LEFT_OUT.contains(&k) || matches!(k, "uid" | "euid" | "auid") {
            return;
        }
        if matches!(v, "?" | "\"?\"" | "(null)" | "(none)" | "") {
            return;
        }
        if may_be_digits(k) {
            plain(v, b);
        } else {
            b.value.clear();
            b.value.push_str(v.trim_matches('"'));
        }
        let to = match k {
            "ppid" => ecs::PARENT_PID,
            "comm" => ecs::PROCESS_NAME,
            "exe" => ecs::PROCESS_EXECUTABLE,
            "cwd" => ecs::PROCESS_WORKING_DIRECTORY,
            "cmd" => ecs::PROCESS_COMMAND_LINE,
            "res" | "result" => {
                self.outcome(matches!(b.value.as_str(), "1" | "success" | "yes"));
                b.name.clear();
                let _ = write!(b.name, "{DATA}{k}");
                b.name.as_str()
            }
            // Whom it is about, and not who did it.
            "acct" => {
                self.event.remove_field(ecs::USER_NAME);
                self.event.remove_field(ecs::USER_ID);
                ecs::USER_NAME
            }
            "addr" if b.value.parse::<IpAddr>().is_ok() => ecs::SOURCE_IP,
            // Several are told apart by a byte no other text has.
            "key" => {
                for one in b.value.split('\u{1}').filter(|k| !k.is_empty()) {
                    self.event.push_field("auditd.data.key", one);
                }
                return;
            }
            k => {
                b.name.clear();
                b.name.push_str(DATA);
                b.name.push_str(k);
                b.name.as_str()
            }
        };
        if to == ecs::USER_NAME || to.starts_with(DATA) {
            self.event.push_field(to, b.value);
        } else {
            self.once(to, b.value);
        }
    }

    fn once(&mut self, name: &str, value: &str) {
        if self.event.field(name).is_none() {
            self.event.push_field(name, value);
        }
    }

    fn outcome(&mut self, good: bool) {
        self.once(ecs::EVENT_OUTCOME, if good { "success" } else { "failure" });
    }

    /// Hands the event on, with a sentence that says what happened.
    fn finish(&mut self, done: &mut impl FnMut(&Event)) {
        self.id.clear();
        if self.skipped {
            return;
        }
        let e = &mut self.event;
        if !self.command.is_empty() {
            // One that is longer is counted as cut.
            e.push_field(ecs::PROCESS_COMMAND_LINE, &self.command);
            if e.field(ecs::EVENT_ACTION).is_none() {
                e.push_field(ecs::EVENT_ACTION, "executed");
            }
        }
        let failed = e.field(ecs::EVENT_OUTCOME) == Some("failure");
        if failed {
            e.set_severity(Severity::Low);
        }
        // The text of the record is used up by what is said of it.
        let record = &mut self.command;
        let text = &mut self.text;
        if self.called {
            text.clear();
            let as_whom = e.field(ecs::USER_NAME).or(e.field(ecs::USER_ID));
            let login = e.field(LOGIN_NAME).or(e.field(LOGIN_ID));
            let as_whom = as_whom.unwrap_or("somebody");
            let who = login.unwrap_or(as_whom);
            text.push_str(who);
            if who != as_whom {
                let _ = write!(text, " as {as_whom}");
            }
            if record.is_empty() {
                let by = e.field(ecs::PROCESS_EXECUTABLE).unwrap_or("a program");
                let of_audit = |f: (&str, &str)| f == (TYPE, "CONFIG_CHANGE");
                let to = e.field(ecs::DESTINATION_IP);
                if e.fields().any(of_audit) {
                    let _ = write!(text, " changed what the audit records with {by}");
                    for name in ["auditd.data.op", "auditd.data.key"] {
                        if let Some(what) = e.field(name) {
                            text.push_str(if name.ends_with("op") { ": " } else { " " });
                            text.push_str(what);
                        }
                    }
                } else if let (Some("connected"), Some(ip)) = (e.field(ecs::EVENT_ACTION), to) {
                    let port = e.field(ecs::DESTINATION_PORT).unwrap_or("?");
                    let _ = write!(text, " connected to {ip} port {port} with {by}");
                } else {
                    let call = e.field("auditd.data.syscall").unwrap_or_default();
                    let _ = write!(text, " called {call} from {by}");
                    let on = e.field(ecs::FILE_PATH).or(e.field("process.target.name"));
                    if let Some(on) = on.or(to).or(e.field("auditd.data.name")) {
                        let _ = write!(text, ": {on}");
                    }
                }
            } else {
                let _ = write!(text, " ran {record}");
            }
            if failed {
                text.push_str(" (refused)");
            }
            e.set_message(text);
        } else {
            if e.field(ecs::EVENT_ACTION).is_none() {
                record.clear();
                record.push_str(&self.first);
                record.make_ascii_lowercase();
                e.push_field(ecs::EVENT_ACTION, record);
            }
            record.clear();
            let _ = write!(record, "{}: {text}", self.first);
            e.set_message(record);
        }
        done(e);
    }
}

/// Takes `line` apart. Nothing if it is no record.
fn record(line: &str) -> Option<Record<'_>> {
    let line = match line.strip_prefix("node=") {
        Some(rest) => rest.split_once(' ')?.1,
        None => line,
    };
    let (kind, rest) = line.strip_prefix("type=")?.split_once(' ')?;
    let (id, rest) = rest.strip_prefix("msg=audit(")?.split_once("):")?;
    let (time, _) = id.split_once(':')?;
    let (secs, part) = time.split_once('.')?;
    let (secs, millis) = (secs.parse::<i64>().ok()?, part.parse::<i64>().ok()?);
    let nanos = secs.checked_mul(1_000)?.checked_add(millis)?;
    let (said, names) = rest.split_once('\u{1d}').unwrap_or((rest, ""));
    Some(Record {
        kind,
        id,
        nanos: nanos.checked_mul(1_000_000)?,
        said,
        names,
    })
}

/// Whether `kind` is meant by `skip`.
fn matches(skip: &str, kind: &str) -> bool {
    match skip.strip_suffix('*') {
        Some(begin) => kind.starts_with(begin),
        None => skip == kind,
    }
}

/// The `name=value` in a text, whatever is between them. Of a value in quotes
/// the quotes stay, but for the single ones around what a program said.
struct Pairs<'a>(&'a str);

impl<'a> Iterator for Pairs<'a> {
    type Item = (&'a str, &'a str);

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            self.0 = self.0.trim_start();
            if self.0.is_empty() {
                return None;
            }
            let end = self.0.find([' ', '=']).unwrap_or(self.0.len());
            let (name, rest) = self.0.split_at(end);
            let Some(rest) = rest.strip_prefix('=') else {
                self.0 = rest;
                continue;
            };
            let (value, rest) = match rest.as_bytes().first() {
                Some(b'\'') => {
                    let rest = rest.get(1..).unwrap_or_default();
                    rest.rsplit_once('\'').unwrap_or((rest, ""))
                }
                Some(b'"') => {
                    let inner = rest.get(1..).unwrap_or_default();
                    let end = inner.find('"').map_or(rest.len(), |e| e + 2);
                    rest.split_at(end)
                }
                _ => rest.split_at(rest.find(' ').unwrap_or(rest.len())),
            };
            self.0 = rest;
            if !name.is_empty() && name.len() <= 32 {
                return Some((name, value));
            }
        }
    }
}

/// What `name` is in a text. The quotes of a name the service adds are taken
/// off.
fn value<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    let (_, v) = Pairs(text).find(|(k, _)| *k == name)?;
    Some(match name.as_bytes().first() {
        Some(b'A'..=b'Z') => v.trim_matches('"'),
        _ => v,
    })
}

/// Names whose values are written as digits if there is anything odd in them.
fn may_be_digits(name: &str) -> bool {
    matches!(
        name,
        "comm"
            | "exe"
            | "name"
            | "cwd"
            | "cmd"
            | "acct"
            | "key"
            | "ocomm"
            | "path"
            | "profile"
            | "data"
            | "old-comm"
            | "vm"
            | "unit"
    )
}

/// Puts into `b.value` what `raw` stands for: what is in quotes, or what the
/// digits are. A byte that ends a text in memory becomes a space.
fn plain(raw: &str, b: &mut Buffers<'_>) {
    b.value.clear();
    if let Some(inner) = raw.strip_prefix('"') {
        b.value.push_str(inner.strip_suffix('"').unwrap_or(inner));
        return;
    }
    let digits = raw.as_bytes();
    if digits.len() < 2
        || !digits.len().is_multiple_of(2)
        || !digits.iter().all(u8::is_ascii_hexdigit)
    {
        b.value.push_str(raw);
        return;
    }
    b.bytes.clear();
    let pairs = digits.as_chunks::<2>().0.iter().take(MAX_VALUE + 1);
    b.bytes
        .extend(pairs.map(|&[h, l]| match digit(h) << 4 | digit(l) {
            0 => b' ',
            n => n,
        }));
    for part in b.bytes.utf8_chunks() {
        b.value.push_str(part.valid());
        if !part.invalid().is_empty() {
            b.value.push(char::REPLACEMENT_CHARACTER);
        }
    }
}

fn digit(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => 0,
    }
}

/// The address and port in what the kernel was given, as digits.
fn address(digits: &str) -> Option<(IpAddr, u16)> {
    let mut b = [0u8; 28];
    let pairs = digits.as_bytes().as_chunks::<2>().0;
    for (to, &[h, l]) in b.iter_mut().zip(pairs) {
        *to = digit(h) << 4 | digit(l);
    }
    let [family, zero, p1, p2, rest @ ..] = b;
    // The family is a number of the machine's own order, and both orders
    // write these two apart.
    let family = family | zero;
    let port = u16::from_be_bytes([p1, p2]);
    let ip = match family {
        2 if pairs.len() >= 8 => {
            let (v4, _) = rest.split_first_chunk::<4>()?;
            IpAddr::V4(Ipv4Addr::from(*v4))
        }
        10 if pairs.len() >= 24 => {
            let (v6, _) = rest.get(4..)?.split_first_chunk::<16>()?;
            IpAddr::V6(Ipv6Addr::from(*v6)).to_canonical()
        }
        _ => return None,
    };
    Some((ip, port))
}

/// A short text that needs no memory of its own.
struct Text<const N: usize> {
    bytes: [u8; N],
    len: usize,
}

impl<const N: usize> Default for Text<N> {
    fn default() -> Self {
        Text {
            bytes: [0; N],
            len: 0,
        }
    }
}

impl<const N: usize> Text<N> {
    fn as_str(&self) -> &str {
        let used = self.bytes.get(..self.len).unwrap_or_default();
        std::str::from_utf8(used).unwrap_or_default()
    }
}

impl<const N: usize> std::fmt::Write for Text<N> {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        let end = self.len + s.len();
        let to = self.bytes.get_mut(self.len..end).ok_or(std::fmt::Error)?;
        to.copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}
