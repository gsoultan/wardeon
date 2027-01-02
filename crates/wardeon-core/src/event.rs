// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

use std::ops::Range;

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
///
/// All field names and values live in one buffer, and [`Event::reset`]
/// empties an event while keeping that buffer, so a parser that reuses one
/// `Event` per worker allocates nothing once it has seen its largest event.
/// The buffers can never grow past what [`Limits`] allows, so keeping them
/// is bounded, not a leak.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    time_unix_nanos: i64,
    source: String,
    severity: Severity,
    message: String,
    /// Every field's name then value, back to back.
    text: String,
    /// Where each field's name and value end in `text`.
    fields: Vec<Span>,
    lost: u32,
    limits: Limits,
}

/// A field's place in [`Event::text`]: its name is `text[start..name_end]`
/// and its value `text[name_end..value_end]`, where `start` is the previous
/// field's `value_end`, or 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Span {
    name_end: u32,
    value_end: u32,
}

impl Event {
    /// An event recorded at `time_unix_nanos` by `source` (such as `sshd`
    /// or `gateon.waf`), with no message and no fields. A source longer
    /// than the name limit is cut to it.
    pub fn new(time_unix_nanos: i64, source: &str, limits: Limits) -> Event {
        let mut event = Event {
            time_unix_nanos,
            source: String::new(),
            severity: Severity::Info,
            message: String::new(),
            text: String::new(),
            fields: Vec::new(),
            lost: 0,
            limits,
        };
        event.reset(time_unix_nanos, source);
        event
    }

    /// Empties the event for a new record at `time_unix_nanos` from
    /// `source`, keeping its buffers. Allocates only when `source` is longer
    /// than any source this event has held.
    pub fn reset(&mut self, time_unix_nanos: i64, source: &str) {
        let (kept, cut) = cut_to(source, self.limits.max_name_bytes);
        self.time_unix_nanos = time_unix_nanos;
        self.source.clear();
        self.source.push_str(kept);
        self.severity = Severity::Info;
        self.message.clear();
        self.text.clear();
        self.fields.clear();
        self.lost = u32::from(cut);
    }

    /// Sets what wrote the event, cut to the name limit. Returns whether it
    /// was cut.
    pub fn set_source(&mut self, source: &str) -> bool {
        let (kept, cut) = cut_to(source, self.limits.max_name_bytes);
        self.source.clear();
        self.source.push_str(kept);
        if cut {
            self.lost = self.lost.saturating_add(1);
        }
        cut
    }

    /// Sets when the event was recorded.
    pub fn set_time_unix_nanos(&mut self, time_unix_nanos: i64) {
        self.time_unix_nanos = time_unix_nanos;
    }

    /// Adds parts a sender already dropped or cut before the event got here.
    pub fn add_lost(&mut self, lost: u32) {
        self.lost = self.lost.saturating_add(lost);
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

    /// Sets the message from what a program or a device wrote, which may be no
    /// UTF-8. What is not becomes `\u{fffd}` and counts as lost once, and
    /// all around it stays: whoever gets one such byte into a line must not
    /// hide the rest of it.
    pub fn set_message_bytes(&mut self, message: &[u8]) {
        if let Ok(text) = std::str::from_utf8(message) {
            self.set_message(text);
            return;
        }
        self.message.clear();
        for part in message.utf8_chunks() {
            let room = |m: &String| self.limits.max_message_bytes.saturating_sub(m.len());
            let (kept, cut) = cut_to(part.valid(), room(&self.message));
            self.message.push_str(kept);
            if cut || room(&self.message) < char::REPLACEMENT_CHARACTER.len_utf8() {
                break;
            }
            if !part.invalid().is_empty() {
                self.message.push(char::REPLACEMENT_CHARACTER);
            }
        }
        self.lost = self.lost.saturating_add(1);
    }

    /// Sets how urgent the event is.
    pub fn set_severity(&mut self, severity: Severity) {
        self.severity = severity;
    }

    /// Adds a field, within the limits. A dropped or cut field is counted in
    /// [`Event::lost`].
    pub fn push_field(&mut self, name: &str, value: &str) -> Push {
        push(
            &mut self.text,
            &mut self.fields,
            &mut self.lost,
            self.limits,
            name,
            value,
        )
    }

    /// Adds a field whose value is `part` of the message, as a decoder does
    /// with an address or a user name it found there. A part that is not a
    /// whole piece of the message adds nothing.
    pub fn push_message_part(&mut self, name: &str, part: Range<usize>) -> Push {
        let Some(value) = self.message.get(part) else {
            return Push::Dropped;
        };
        push(
            &mut self.text,
            &mut self.fields,
            &mut self.lost,
            self.limits,
            name,
            value,
        )
    }

    /// Adds a field whose value is what wrote the event, before that becomes
    /// what kind of line it is.
    pub fn push_source(&mut self, name: &str) -> Push {
        push(
            &mut self.text,
            &mut self.fields,
            &mut self.lost,
            self.limits,
            name,
            &self.source,
        )
    }

    /// Sets what wrote the event to `part` of the message.
    pub fn set_source_from_message(&mut self, part: Range<usize>) {
        if let Some(s) = self.message.get(part) {
            let (kept, _) = cut_to(s, self.limits.max_name_bytes);
            self.source.clear();
            self.source.push_str(kept);
        }
    }

    /// Takes out every field with this name, as of a name that only the hub
    /// may use.
    pub fn remove_field(&mut self, name: &str) {
        let mut start = 0usize;
        let mut i = 0;
        while let Some(span) = self.fields.get(i).copied() {
            let (name_end, value_end) = (span.name_end as usize, span.value_end as usize);
            if self.text.get(start..name_end) != Some(name) {
                start = value_end;
                i += 1;
                continue;
            }
            self.text.drain(start..value_end);
            self.fields.remove(i);
            let gone = u32::try_from(value_end - start).unwrap_or(u32::MAX);
            for later in self.fields.iter_mut().skip(i) {
                later.name_end = later.name_end.saturating_sub(gone);
                later.value_end = later.value_end.saturating_sub(gone);
            }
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
        let mut start = 0usize;
        for span in &self.fields {
            let (name_end, value_end) = (span.name_end as usize, span.value_end as usize);
            // Most are told apart by their length, without a look at them.
            if name_end.wrapping_sub(start) == name.len()
                && self.text.as_bytes().get(start..name_end) == Some(name.as_bytes())
            {
                return self.text.get(name_end..value_end);
            }
            start = value_end;
        }
        None
    }

    /// The fields in the order they were added.
    pub fn fields(&self) -> impl Iterator<Item = (&str, &str)> {
        let mut start = 0usize;
        self.fields.iter().map(move |span| {
            let name_end = span.name_end as usize;
            let value_end = span.value_end as usize;
            let name = self.text.get(start..name_end).unwrap_or("");
            let value = self.text.get(name_end..value_end).unwrap_or("");
            start = value_end;
            (name, value)
        })
    }

    /// The name and value of the field added `i`th, from 0.
    pub fn field_at(&self, i: usize) -> Option<(&str, &str)> {
        let span = self.fields.get(i)?;
        let start = match i.checked_sub(1) {
            Some(p) => self.fields.get(p)?.value_end as usize,
            None => 0,
        };
        let name_end = span.name_end as usize;
        Some((
            self.text.get(start..name_end)?,
            self.text.get(name_end..span.value_end as usize)?,
        ))
    }

    /// How many fields the event holds.
    pub fn field_count(&self) -> usize {
        self.fields.len()
    }

    /// How many parts of the event were dropped or cut to fit the limits.
    /// Zero means the event is stored as it arrived.
    pub fn lost(&self) -> u32 {
        self.lost
    }
}

/// Adds a field to `text` and `fields`, which an event keeps apart from its
/// message so a value can be copied from one to the other.
fn push(
    text: &mut String,
    fields: &mut Vec<Span>,
    lost: &mut u32,
    limits: Limits,
    name: &str,
    value: &str,
) -> Push {
    if name.is_empty() || name.len() > limits.max_name_bytes || fields.len() >= limits.max_fields {
        *lost = lost.saturating_add(1);
        return Push::Dropped;
    }
    let (kept, cut) = cut_to(value, limits.max_value_bytes);
    // The limits bound `text` far below 4 GiB, but a field that would not
    // fit a u32 offset is dropped rather than recorded wrongly.
    let (Ok(name_end), Ok(value_end)) = (
        u32::try_from(text.len() + name.len()),
        u32::try_from(text.len() + name.len() + kept.len()),
    ) else {
        *lost = lost.saturating_add(1);
        return Push::Dropped;
    };
    text.push_str(name);
    text.push_str(kept);
    fields.push(Span {
        name_end,
        value_end,
    });
    if cut {
        *lost = lost.saturating_add(1);
        Push::Truncated
    } else {
        Push::Stored
    }
}

/// `s` cut to at most `max` bytes on a character boundary, and whether it
/// was cut. Cutting inside a character would store invalid UTF-8 halves that
/// different readers decode differently.
pub(crate) fn cut_to(s: &str, max: usize) -> (&str, bool) {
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
    fn a_field_is_taken_out_wherever_it_is_and_the_others_stay() {
        let mut e = Event::new(1, "app", Limits::DEFAULT);
        for (n, v) in [
            ("x", "1"),
            ("a", "2"),
            ("x", ""),
            ("x", "3"),
            ("bb", "4"),
            ("x", "5"),
        ] {
            e.push_field(n, v);
        }
        e.remove_field("none");
        assert_eq!(e.field_count(), 6);
        e.remove_field("x");
        assert_eq!(e.fields().collect::<Vec<_>>(), [("a", "2"), ("bb", "4")]);
        e.push_field("x", "6");
        assert_eq!((e.field("x"), e.field("bb")), (Some("6"), Some("4")));
        assert_eq!(e.field_at(2), Some(("x", "6")));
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
    fn a_byte_that_is_no_text_hides_nothing_around_it() {
        let mut e = Event::new(1, "app", Limits::DEFAULT);
        e.set_message_bytes(b"login of \xff\xfe failed from 203.0.113.7");
        let want = "login of \u{fffd}\u{fffd} failed from 203.0.113.7";
        assert_eq!((e.message(), e.lost()), (want, 1));
        e.reset(1, "app");
        e.set_message_bytes("gr\u{fc}n".as_bytes());
        assert_eq!((e.message(), e.lost()), ("gr\u{fc}n", 0));
        // Never past the limit, though one byte becomes three.
        let mut e = Event::new(1, "app", small());
        for (bytes, want) in [
            (&[0xff; 9][..], "\u{fffd}\u{fffd}\u{fffd}"),
            (b"12345678\xff9", "12345678"),
            (b"\xff12345678901", "\u{fffd}1234567"),
            (b"\xff", "\u{fffd}"),
        ] {
            e.reset(1, "app");
            e.set_message_bytes(bytes);
            assert_eq!((e.message(), e.lost()), (want, 1));
        }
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

    #[test]
    fn reset_empties_the_event_for_the_next_record() {
        let mut e = Event::new(1, "sshd", small());
        e.set_message("hello");
        e.set_severity(Severity::High);
        e.push_field(ecs::USER_NAME, "root");
        e.push_field(ecs::SOURCE_IP, "1234567890");
        e.reset(2, "auditd");
        assert_eq!(e.time_unix_nanos(), 2);
        assert_eq!(e.source(), "auditd");
        assert_eq!(e.severity(), Severity::Info);
        assert_eq!(e.message(), "");
        assert_eq!(e.field_count(), 0);
        assert_eq!(e.lost(), 0);
        assert_eq!(e.push_field(ecs::HOST_NAME, "web1"), Push::Stored);
        assert_eq!(
            e.fields().collect::<Vec<_>>(),
            vec![(ecs::HOST_NAME, "web1")]
        );
    }

    #[test]
    fn fields_keep_their_own_names_and_values() {
        let mut e = Event::new(1, "sshd", Limits::DEFAULT);
        e.push_field("a", "1");
        e.push_field("bb", "");
        e.push_field("ccc", "333");
        assert_eq!(
            e.fields().collect::<Vec<_>>(),
            vec![("a", "1"), ("bb", ""), ("ccc", "333")]
        );
        assert_eq!(e.field("bb"), Some(""));
        assert_eq!(e.field("ccc"), Some("333"));
        assert_eq!(e.field("c"), None);
        assert_eq!(e.field_at(0), Some(("a", "1")));
        assert_eq!(e.field_at(2), Some(("ccc", "333")));
        assert_eq!(e.field_at(3), None);
    }

    #[test]
    fn part_of_the_message_becomes_a_field() {
        let mut e = Event::new(1, "file", Limits::DEFAULT);
        e.set_message("sshd: from é 10.0.0.1");
        assert_eq!(e.push_message_part(ecs::SOURCE_IP, 14..22), Push::Stored);
        assert_eq!(e.field(ecs::SOURCE_IP), Some("10.0.0.1"));
        // Inside a character, or past the end: nothing, not a panic.
        assert_eq!(e.push_message_part("x", 12..14), Push::Dropped);
        assert_eq!(e.push_message_part("x", 14..99), Push::Dropped);
        e.set_source_from_message(0..4);
        assert_eq!(e.source(), "sshd");
    }
}
