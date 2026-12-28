// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

use crate::Severity;

/// The ceilings on one event. Every part of an event is written by a host,
/// a device or a client an attacker may control, so none of it is stored
/// beyond these sizes. The defaults hold a long syslog line or a Windows
/// event with room to spare, and bound one event at about 300 KiB.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// The most fields one event keeps; later ones are dropped and counted.
    pub max_fields: usize,
    /// The longest field name, in bytes; a longer name drops the field.
    pub max_name_bytes: usize,
    /// The longest field value, in bytes; a longer value is cut.
    pub max_value_bytes: usize,
    /// The longest message, in bytes; a longer message is cut.
    pub max_message_bytes: usize,
}

impl Limits {
    /// The ceilings Wardeon uses unless an operator sets others.
    pub const DEFAULT: Limits = Limits {
        max_fields: 64,
        max_name_bytes: 128,
        max_value_bytes: 4096,
        max_message_bytes: 16 * 1024,
    };
}

impl Default for Limits {
    fn default() -> Self {
        Limits::DEFAULT
    }
}

/// What [`Event::push_field`] did with a field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Push {
    /// Stored whole.
    Stored,
    /// Stored with its value cut to the limit.
    Truncated,
    /// Not stored: the event already holds its most fields, or the name is
    /// empty or too long.
    Dropped,
}

/// One record from a host, a device or Gateon.
///
/// Built through [`Event::new`], [`Event::set_message`] and
/// [`Event::push_field`], which enforce [`Limits`]; the fields are private
/// so nothing can grow an event past them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    time_unix_nanos: i64,
    source: String,
    severity: Severity,
    message: String,
    fields: Vec<(String, String)>,
    lost: u32,
    limits: Limits,
}

impl Event {
    /// An event recorded at `time_unix_nanos` by `source` (such as `sshd`
    /// or `gateon.waf`), with no message and no fields. A source longer
    /// than the name limit is cut to it.
    pub fn new(time_unix_nanos: i64, source: &str, limits: Limits) -> Event {
        let (source, cut) = cut_to(source, limits.max_name_bytes);
        Event {
            time_unix_nanos,
            source: source.to_owned(),
            severity: Severity::Info,
            message: String::new(),
            fields: Vec::new(),
            lost: u32::from(cut),
            limits,
        }
    }

    /// Sets the message, cut to the limit. Returns whether it was cut.
    pub fn set_message(&mut self, message: &str) -> bool {
        let (kept, cut) = cut_to(message, self.limits.max_message_bytes);
        self.message.clear();
        self.message.push_str(kept);
        if cut {
            self.lost = self.lost.saturating_add(1);
        }
        cut
    }

    /// Sets how urgent the event is.
    pub fn set_severity(&mut self, severity: Severity) {
        self.severity = severity;
    }

    /// Adds a field, within the limits. A dropped or cut field is counted in
    /// [`Event::lost`].
    pub fn push_field(&mut self, name: &str, value: &str) -> Push {
        let limits = self.limits;
        if name.is_empty()
            || name.len() > limits.max_name_bytes
            || self.fields.len() >= limits.max_fields
        {
            self.lost = self.lost.saturating_add(1);
            return Push::Dropped;
        }
        let (kept, cut) = cut_to(value, limits.max_value_bytes);
        self.fields.push((name.to_owned(), kept.to_owned()));
        if cut {
            self.lost = self.lost.saturating_add(1);
            Push::Truncated
        } else {
            Push::Stored
        }
    }

    /// When the event was recorded, in nanoseconds since the Unix epoch.
    pub fn time_unix_nanos(&self) -> i64 {
        self.time_unix_nanos
    }

    /// What wrote the event.
    pub fn source(&self) -> &str {
        &self.source
    }

    /// How urgent the event is.
    pub fn severity(&self) -> Severity {
        self.severity
    }

    /// The message, possibly cut.
    pub fn message(&self) -> &str {
        &self.message
    }

    /// The value of the first field with this name.
    pub fn field(&self, name: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    /// The fields in the order they were added.
    pub fn fields(&self) -> impl Iterator<Item = (&str, &str)> {
        self.fields.iter().map(|(n, v)| (n.as_str(), v.as_str()))
    }

    /// How many parts of the event were dropped or cut to fit the limits.
    /// Zero means the event is stored as it arrived.
    pub fn lost(&self) -> u32 {
        self.lost
    }
}

/// `s` cut to at most `max` bytes on a character boundary, and whether it
/// was cut. Cutting inside a character would store invalid UTF-8 halves that
/// different readers decode differently.
fn cut_to(s: &str, max: usize) -> (&str, bool) {
    if s.len() <= max {
        return (s, false);
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    (s.get(..end).unwrap_or(""), true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ecs;

    fn small() -> Limits {
        Limits {
            max_fields: 2,
            max_name_bytes: 16,
            max_value_bytes: 8,
            max_message_bytes: 10,
        }
    }

    #[test]
    fn a_field_within_limits_is_stored_whole() {
        let mut e = Event::new(1, "sshd", small());
        assert_eq!(e.push_field(ecs::USER_NAME, "root"), Push::Stored);
        assert_eq!(e.field(ecs::USER_NAME), Some("root"));
        assert_eq!(e.lost(), 0);
    }

    #[test]
    fn a_long_value_is_cut_and_counted() {
        let mut e = Event::new(1, "sshd", small());
        assert_eq!(e.push_field("a", "0123456789"), Push::Truncated);
        assert_eq!(e.field("a"), Some("01234567"));
        assert_eq!(e.lost(), 1);
    }

    #[test]
    fn fields_past_the_ceiling_are_dropped_and_counted() {
        let mut e = Event::new(1, "sshd", small());
        e.push_field("a", "1");
        e.push_field("b", "2");
        assert_eq!(e.push_field("c", "3"), Push::Dropped);
        assert_eq!(e.fields().count(), 2);
        assert_eq!(e.lost(), 1);
    }

    #[test]
    fn an_empty_or_oversized_name_is_dropped() {
        let mut e = Event::new(1, "sshd", small());
        assert_eq!(e.push_field("", "x"), Push::Dropped);
        assert_eq!(e.push_field("a-name-longer-than-16", "x"), Push::Dropped);
        assert_eq!(e.lost(), 2);
    }

    #[test]
    fn cutting_never_splits_a_character() {
        let mut e = Event::new(1, "sshd", small());
        // "a" is one byte and each "é" two, so byte 8 falls inside the
        // fourth "é": the cut must step back to byte 7, not split it.
        assert_eq!(e.push_field("a", "aéééé"), Push::Truncated);
        assert_eq!(e.field("a"), Some("aééé"));
        // Byte 10 falls inside the fourth "ü".
        assert!(e.set_message("ü ü ü ü ü ü"));
        assert_eq!(e.message(), "ü ü ü ");
    }

    #[test]
    fn a_long_message_is_cut_to_the_limit() {
        let mut e = Event::new(1, "sshd", small());
        assert!(e.set_message("Failed password for root"));
        assert_eq!(e.message(), "Failed pas");
        assert_eq!(e.lost(), 1);
    }

    #[test]
    fn default_limits_bound_one_event() {
        let l = Limits::DEFAULT;
        let bound = l.max_message_bytes + l.max_fields * (l.max_name_bytes + l.max_value_bytes);
        assert!(bound <= 300 * 1024, "one event may hold {bound} bytes");
    }
}
