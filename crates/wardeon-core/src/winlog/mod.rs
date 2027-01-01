// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Turns an event from a log of Windows into one of ours.
//!
//! Windows gives an event as XML: what every event has (`System`), and then
//! its own values, most with a name. They get the names that such things have
//! in all of Wardeon ([`windows::field`]), so a sign-in on Windows has its
//! account and address in the same fields as one over SSH, and the event gets
//! a sentence that says what happened.
//!
//! This is ordinary code with nothing of Windows in it, so it is tested on
//! every system. It keeps its buffers: once warm, it allocates nothing.
//!
//! The hub has it too: a rule about Windows gives its test events as Windows
//! writes them, and they are read in the same way as the agent does.

mod words;
mod xml;

use std::fmt::Write as _;
use std::net::IpAddr;

use crate::windows::{self, CODE, DATA, PROVIDER, RECORD_ID, WRITTEN_BY};
use crate::{Event, Limits, Severity, ecs, source, time};

use xml::{Piece, Xml, attribute, unescape};

/// A log to read, and what not to read of it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Log {
    /// As Windows calls it, such as `Security`.
    pub name: String,
    /// Events that are left where they are, by what kind they are.
    pub skip: Vec<u32>,
}

impl Log {
    /// What to ask Windows for, in its XML. Its own service leaves out what is
    /// not wanted, and that takes less than to read it here.
    #[must_use]
    pub fn query(&self) -> String {
        // It understands no more than about 20 tests in one filter.
        const MOST: usize = 20;
        let mut name = String::new();
        for c in self.name.chars() {
            match c {
                '&' => name.push_str("&amp;"),
                '<' => name.push_str("&lt;"),
                '"' => name.push_str("&quot;"),
                c => name.push(c),
            }
        }
        let mut q = format!(
            "<QueryList><Query Id=\"0\" Path=\"{name}\"><Select Path=\"{name}\">*</Select>"
        );
        for some in self.skip.chunks(MOST) {
            let _ = write!(q, "<Suppress Path=\"{name}\">*[System[(");
            for (i, id) in some.iter().enumerate() {
                let or = if i == 0 { "" } else { " or " };
                let _ = write!(q, "{or}EventID={id}");
            }
            q.push_str(")]]</Suppress>");
        }
        q.push_str("</Query></QueryList>");
        q
    }
}

/// Where an event is in its log.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Place {
    /// Its number. A log that was made anew begins again at 1.
    pub record: u64,
    /// When it was written, in nanoseconds since 1970, which tells it from
    /// another one with the same number.
    pub time: i64,
}

/// Reads events, one after another.
pub struct Reader {
    event: Event,
    name: String,
    value: String,
    /// The values that have no name.
    text: String,
}

/// Which part of an event is being read.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Part {
    System,
    /// Values, as `<Data Name="x">`.
    Data,
    /// Values as elements with names of their own.
    Own,
    /// What the host it was forwarded from says of it.
    Rendered,
    Other,
}

/// Events whose values do not mean what their names say.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// It is about a group.
    Group,
    /// `ProcessId` is of the one that started the other.
    Started,
    /// `Param1` to `Param3` are the account, its domain and the address.
    RemoteDesktop,
    /// SQL Server, which has the address in its text and, if it is a wrong
    /// password, the account first.
    Sql {
        login: bool,
    },
    /// The SSH server, whose text is a line like on Linux.
    Ssh,
    Other,
}

impl Reader {
    /// A reader whose events keep to `limits`.
    #[must_use]
    pub fn new(limits: Limits) -> Reader {
        Reader {
            event: Event::new(0, "", limits),
            name: String::new(),
            value: String::new(),
            text: String::new(),
        }
    }

    /// The event in `xml`, and where it is in its log. `None` if there is
    /// none.
    pub fn read(&mut self, xml: &str) -> Option<(&Event, Place)> {
        self.event.reset(0, "");
        self.text.clear();
        let mut place = Place::default();
        let (mut part, mut kind) = (Part::Other, Kind::Other);
        let mut said = false;
        let mut depth = 0usize;
        let mut first = None;
        // The element that began last, as long as nothing else did.
        let mut at: Option<&str> = None;
        for piece in Xml(xml) {
            match piece {
                Piece::Open {
                    name,
                    attributes,
                    closed,
                } => {
                    self.value.clear();
                    at = Some(name);
                    if depth == 1 {
                        part = match name {
                            "System" => Part::System,
                            "EventData" => Part::Data,
                            "UserData" => Part::Own,
                            "RenderingInfo" => Part::Rendered,
                            _ => Part::Other,
                        };
                        if first.is_none() && matches!(part, Part::Data | Part::Own) {
                            first = Some(self.event.field_count());
                            kind = self.kind();
                        }
                    } else if depth > 1 && part == Part::System {
                        self.system(name, attributes, &mut place);
                    } else if depth > 1 && part == Part::Data {
                        self.name.clear();
                        if let Some(own) = attribute(attributes, "Name") {
                            unescape(own, &mut self.name);
                        }
                    }
                    if closed {
                        at = None;
                    } else {
                        depth += 1;
                    }
                }
                Piece::Text(text) if at.is_some() => unescape(text, &mut self.value),
                Piece::Text(_) => {}
                Piece::Close => {
                    depth = depth.saturating_sub(1);
                    let Some(name) = at.take() else { continue };
                    match part {
                        Part::System => self.written(name, &mut place),
                        Part::Data if name == "Binary" => {}
                        Part::Data if self.name.is_empty() => self.unnamed(kind),
                        Part::Data => said |= self.named(kind),
                        Part::Own => {
                            self.name.clear();
                            self.name.push_str(name);
                            said |= self.named(kind);
                        }
                        Part::Rendered if name == "Message" => {
                            self.event.set_message(self.value.trim());
                            said = true;
                        }
                        Part::Rendered | Part::Other => {}
                    }
                }
            }
        }
        if place.record == 0 {
            return None;
        }
        self.finish(first.unwrap_or(self.event.field_count()), said);
        Some((&self.event, place))
    }

    /// What every event has, where it is an attribute.
    fn system(&mut self, name: &str, attributes: &str, place: &mut Place) {
        let (of, to) = match name {
            "Provider" => ("Name", PROVIDER),
            "Security" => ("UserID", WRITTEN_BY),
            "TimeCreated" => ("SystemTime", ""),
            "Execution" => ("ProcessID", ecs::PROCESS_PID),
            _ => return,
        };
        let Some(value) = attribute(attributes, of) else {
            return;
        };
        if to.is_empty() {
            if let Some(t) = time::parse(value) {
                place.time = t;
                self.event.set_time_unix_nanos(t);
            }
            return;
        }
        // PowerShell writes of itself. Others write for programs that have
        // another number, which the event then gives.
        let power_shell = || {
            let provider = self.event.field(PROVIDER).unwrap_or_default();
            provider.contains("PowerShell")
        };
        if to == ecs::PROCESS_PID && !power_shell() {
            return;
        }
        self.value.clear();
        unescape(value, &mut self.value);
        self.event.push_field(to, &self.value);
        self.value.clear();
    }

    /// What every event has, where it is text.
    fn written(&mut self, name: &str, place: &mut Place) {
        let value = self.value.trim();
        match name {
            "EventID" => {
                self.event.push_field(CODE, value);
            }
            "EventRecordID" => {
                place.record = value.parse().unwrap_or(0);
                self.event.push_field(RECORD_ID, value);
            }
            "Computer" => {
                self.event.push_field(ecs::HOST_NAME, value);
            }
            "Channel" => {
                self.event.set_source(source::allowed(value));
            }
            "Level" => self.event.set_severity(match value {
                "1" => Severity::Critical,
                "2" => Severity::High,
                "3" => Severity::Medium,
                _ => Severity::Info,
            }),
            "Keywords" => {
                let bits = value.strip_prefix("0x").unwrap_or(value);
                let bits = u64::from_str_radix(bits, 16).unwrap_or(0);
                let outcome = if bits & (1 << 52) != 0 {
                    self.event.set_severity(Severity::Low);
                    "failure"
                } else if bits & (1 << 53) != 0 {
                    "success"
                } else {
                    return;
                };
                self.event.push_field(ecs::EVENT_OUTCOME, outcome);
            }
            _ => {}
        }
    }

    /// What the values of this event mean.
    fn kind(&self) -> Kind {
        let code = self.event.field(CODE).and_then(|c| c.parse::<u32>().ok());
        let provider = self.event.field(PROVIDER).unwrap_or_default();
        match (self.event.source(), code) {
            ("Security", Some(4688)) => Kind::Started,
            ("Security", Some(4727..=4735 | 4737 | 4744..=4764 | 4799)) => Kind::Group,
            (
                "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational",
                Some(1149),
            ) => Kind::RemoteDesktop,
            ("Application", code) if provider.starts_with("MSSQL") => Kind::Sql {
                login: code == Some(18456),
            },
            ("OpenSSH/Operational", _) => Kind::Ssh,
            _ => Kind::Other,
        }
    }

    /// A value without a name: its text is all there is.
    fn unnamed(&mut self, kind: Kind) {
        let value = self.value.trim();
        if value.is_empty() {
            return;
        }
        if let Kind::Sql { login } = kind {
            if login && self.text.is_empty() {
                self.event.push_field(ecs::USER_NAME, value);
            }
            let client = value
                .strip_prefix("[CLIENT: ")
                .and_then(|c| c.strip_suffix(']'));
            if let Some(ip) = client.and_then(address) {
                self.event.push_field(ecs::SOURCE_IP, ip);
            }
        }
        if !self.text.is_empty() {
            self.text.push(' ');
        }
        self.text.push_str(value);
    }

    /// A value with a name. Says whether it is what the event says.
    fn named(&mut self, kind: Kind) -> bool {
        let Reader {
            event, name, value, ..
        } = self;
        let mut is = value.trim();
        // What Windows writes where there is nothing.
        if ["", "-", "{00000000-0000-0000-0000-000000000000}"].contains(&is) {
            return false;
        }
        // Defender's have spaces.
        name.retain(|c| c != ' ');
        if name == "ScriptBlockText" || (kind == Kind::Ssh && name == "payload") {
            event.set_message(is);
            return true;
        }
        if kind == Kind::Ssh && name == "process" {
            event.set_source(source::allowed(is));
            return false;
        }
        let to = match (kind, name.as_str()) {
            (Kind::Group, "TargetUserName" | "TargetDomainName" | "TargetSid") => {
                windows::of_group(name)
            }
            (Kind::Started, "ProcessId") => Some(ecs::PARENT_PID),
            (Kind::RemoteDesktop, "Param1") => Some(ecs::USER_NAME),
            (Kind::RemoteDesktop, "Param2") => Some(ecs::USER_DOMAIN),
            (Kind::RemoteDesktop, "Param3") => Some(ecs::SOURCE_IP),
            _ => windows::field(name),
        };
        match to {
            Some(ecs::USER_NAME) if name != "TargetUserName" => {
                if let Some((domain, user)) = is.split_once('\\')
                    && event.field(ecs::USER_NAME).is_none()
                {
                    event.push_field(ecs::USER_DOMAIN, domain);
                    is = user;
                }
            }
            Some(ecs::PROCESS_PID | ecs::PARENT_PID) => {
                if let Some(n) = is.strip_prefix("0x")
                    && let Ok(n) = u64::from_str_radix(n, 16)
                {
                    value.clear();
                    let _ = write!(value, "{n}");
                    is = value.as_str();
                }
            }
            _ => {}
        }
        // An address has to be one: rules count and block by it.
        let to = match to {
            Some(ip @ (ecs::SOURCE_IP | ecs::DESTINATION_IP)) => match address(is) {
                Some(a) => {
                    is = a;
                    Some(ip)
                }
                None => None,
            },
            other => other,
        };
        match to.filter(|t| event.field(t).is_none()) {
            Some(to) => event.push_field(to, is),
            None => {
                name.insert_str(0, DATA);
                event.push_field(name, is)
            }
        };
        false
    }

    /// Adds what is only known at the end. The event's own values begin at
    /// the field number `first`.
    fn finish(&mut self, first: usize, said: bool) {
        let Reader {
            event, value, text, ..
        } = self;
        // About nobody else, it is about who did it.
        if event.field(ecs::USER_NAME).is_none() && event.field(ecs::GROUP_NAME).is_none() {
            for (from, to) in [
                ("SubjectUserName", ecs::USER_NAME),
                ("SubjectDomainName", ecs::USER_DOMAIN),
            ] {
                if let Some(v) = words::own(event, from) {
                    value.clear();
                    value.push_str(v);
                    event.push_field(to, value);
                }
            }
        }
        if said {
            return;
        }
        if text.is_empty() {
            words::say(event, first, value);
            event.set_message(value);
        } else {
            event.set_message(text);
        }
    }
}

/// `text` as an address, if it is one: an IPv4 address written as IPv6 is
/// the IPv4 address.
fn address(text: &str) -> Option<&str> {
    let text = text.strip_prefix("::ffff:").unwrap_or(text);
    // IPv6 with the number of the network card it was seen on.
    let text = text.split('%').next().unwrap_or_default();
    text.parse::<IpAddr>().is_ok().then_some(text)
}

#[cfg(test)]
mod tests;
