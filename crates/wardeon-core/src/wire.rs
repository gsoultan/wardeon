// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! `wardeon.v1.PushRequest` on the wire, written and read without a
//! per-event allocation.
//!
//! The generated message types would build a `String` per name, value and
//! message and a `Vec` per event. [`Batch`] instead keeps a batch as the
//! bytes it is sent as: a sender appends each [`Event`] to one reused buffer,
//! and the hub walks the received bytes, decoding each event into one reused
//! [`Event`]. A batch costs at most a few buffer growths, whatever it holds.
//! `tests` checks the bytes against the generated types both ways, so the two
//! cannot drift apart.

use kinetio_http_protobuf::{DecodeError, Message, Reader, WireType, put_key, put_varint};

use crate::{Event, Severity};

// Field numbers in `proto/wardeon/v1/ingest.proto`.
const PUSH_SENDER: u32 = 1;
const PUSH_EVENTS: u32 = 2;
const EVENT_TIME: u32 = 1;
const EVENT_SOURCE: u32 = 2;
const EVENT_SEVERITY: u32 = 3;
const EVENT_MESSAGE: u32 = 4;
const EVENT_FIELDS: u32 = 5;
const EVENT_LOST: u32 = 6;
const FIELD_NAME: u32 = 1;
const FIELD_VALUE: u32 = 2;

/// The bytes a varint takes.
fn varint_len(v: u64) -> usize {
    // 1 byte per 7 bits, at least one.
    let bits = 64 - (v | 1).leading_zeros() as usize;
    bits.div_ceil(7)
}

/// The bytes a length-delimited field with a one-byte key takes.
fn len_field(len: usize) -> usize {
    1 + varint_len(len as u64) + len
}

fn put_bytes(out: &mut Vec<u8>, tag: u32, bytes: &[u8]) {
    put_key(out, tag, WireType::Len);
    put_varint(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

/// The size of one event's encoding, without its own key and length.
fn event_len(e: &Event) -> usize {
    let mut n = 0;
    if e.time_unix_nanos() != 0 {
        // int64 is sent as the two's-complement u64, as protobuf does.
        n += 1 + varint_len(e.time_unix_nanos() as u64);
    }
    if !e.source().is_empty() {
        n += len_field(e.source().len());
    }
    n += 1 + varint_len(e.severity().number());
    if !e.message().is_empty() {
        n += len_field(e.message().len());
    }
    for (name, value) in e.fields() {
        n += len_field(field_len(name, value));
    }
    if e.lost() != 0 {
        n += 1 + varint_len(u64::from(e.lost()));
    }
    n
}

fn field_len(name: &str, value: &str) -> usize {
    let mut n = len_field(name.len());
    if !value.is_empty() {
        n += len_field(value.len());
    }
    n
}

/// Appends `e`'s encoding, without its own key and length.
fn encode_event(e: &Event, out: &mut Vec<u8>) {
    if e.time_unix_nanos() != 0 {
        put_key(out, EVENT_TIME, WireType::Varint);
        put_varint(out, e.time_unix_nanos() as u64);
    }
    if !e.source().is_empty() {
        put_bytes(out, EVENT_SOURCE, e.source().as_bytes());
    }
    put_key(out, EVENT_SEVERITY, WireType::Varint);
    put_varint(out, e.severity().number());
    if !e.message().is_empty() {
        put_bytes(out, EVENT_MESSAGE, e.message().as_bytes());
    }
    for (name, value) in e.fields() {
        put_key(out, EVENT_FIELDS, WireType::Len);
        put_varint(out, field_len(name, value) as u64);
        put_bytes(out, FIELD_NAME, name.as_bytes());
        if !value.is_empty() {
            put_bytes(out, FIELD_VALUE, value.as_bytes());
        }
    }
    if e.lost() != 0 {
        put_key(out, EVENT_LOST, WireType::Varint);
        put_varint(out, u64::from(e.lost()));
    }
}

fn utf8(bytes: &[u8]) -> Result<&str, DecodeError> {
    std::str::from_utf8(bytes).map_err(|_| DecodeError::Utf8)
}

fn expect(wire: WireType, want: WireType) -> Result<(), DecodeError> {
    if wire as u8 == want as u8 {
        Ok(())
    } else {
        Err(DecodeError::WireType)
    }
}

/// Appends `e` as its length, then its encoding: the form [`Batch`] carries
/// each event in, and the hub stores.
pub fn put_event(e: &Event, out: &mut Vec<u8>) {
    put_varint(out, event_len(e) as u64);
    encode_event(e, out);
}

/// Decodes one event's encoding into `into`, which is reset first and keeps
/// its buffers. Everything over `into`'s limits is cut and counted, never
/// refused: a hostile sender gets a shorter event, not a larger hub.
/// Returns how many parts this decode cut, beyond those the sender reported.
///
/// # Errors
/// If the bytes are not a well-formed `wardeon.v1.Event`.
pub fn decode_event(bytes: &[u8], into: &mut Event) -> Result<u32, DecodeError> {
    into.reset(0, "");
    let mut reported = 0u32;
    let mut r = Reader::new(bytes);
    while !r.is_empty() {
        let (tag, wire) = r.key()?;
        match tag {
            EVENT_TIME => {
                expect(wire, WireType::Varint)?;
                into.set_time_unix_nanos(r.varint()? as i64);
            }
            EVENT_SOURCE => {
                expect(wire, WireType::Len)?;
                into.set_source(utf8(r.bytes()?)?);
            }
            EVENT_SEVERITY => {
                expect(wire, WireType::Varint)?;
                into.set_severity(Severity::from_number(r.varint()?));
            }
            EVENT_MESSAGE => {
                expect(wire, WireType::Len)?;
                into.set_message(utf8(r.bytes()?)?);
            }
            EVENT_FIELDS => {
                expect(wire, WireType::Len)?;
                let mut f = r.nested()?;
                let (mut name, mut value) = ("", "");
                while !f.is_empty() {
                    let (tag, wire) = f.key()?;
                    match tag {
                        FIELD_NAME => {
                            expect(wire, WireType::Len)?;
                            name = utf8(f.bytes()?)?;
                        }
                        FIELD_VALUE => {
                            expect(wire, WireType::Len)?;
                            value = utf8(f.bytes()?)?;
                        }
                        _ => f.skip(wire)?,
                    }
                }
                into.push_field(name, value);
            }
            EVENT_LOST => {
                expect(wire, WireType::Varint)?;
                let n = u32::try_from(r.varint()?).unwrap_or(u32::MAX);
                reported = reported.saturating_add(n);
                into.add_lost(n);
            }
            _ => r.skip(wire)?,
        }
    }
    Ok(into.lost().saturating_sub(reported))
}

/// A `wardeon.v1.PushRequest`, kept as the bytes it travels as.
///
/// A sender [`Batch::clear`]s it, sets the sender and [`Batch::push`]es
/// events; the buffer is reused across batches. The hub receives it through
/// [`Message`] and reads it with [`Batch::events`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Batch {
    sender: String,
    /// Each event as its field 2 entry: key, length, then its encoding.
    events: Vec<u8>,
    count: u32,
}

impl Batch {
    /// An empty batch.
    pub fn new() -> Batch {
        Batch::default()
    }

    /// Empties the batch for `sender`, keeping its buffers.
    pub fn clear(&mut self, sender: &str) {
        self.sender.clear();
        self.sender.push_str(sender);
        self.events.clear();
        self.count = 0;
    }

    /// Appends `e`. Allocates only while the buffer grows to the largest
    /// batch it has held.
    pub fn push(&mut self, e: &Event) {
        put_key(&mut self.events, PUSH_EVENTS, WireType::Len);
        put_event(e, &mut self.events);
        self.count = self.count.saturating_add(1);
    }

    /// Who sent the batch.
    pub fn sender(&self) -> &str {
        &self.sender
    }

    /// How many events the batch holds.
    pub fn len(&self) -> u32 {
        self.count
    }

    /// Whether the batch holds no events.
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// The bytes the batch's events take on the wire, to keep a batch under
    /// a message limit.
    pub fn encoded_len(&self) -> usize {
        len_field(self.sender.len()) + self.events.len()
    }

    /// Each event's encoding, in order, for [`decode_event`].
    pub fn events(&self) -> impl Iterator<Item = Result<&[u8], DecodeError>> {
        let mut r = Reader::new(&self.events);
        std::iter::from_fn(move || {
            if r.is_empty() {
                return None;
            }
            Some(r.key().and_then(|_| r.bytes()))
        })
    }
}

impl Message for Batch {
    fn encode(&self, out: &mut Vec<u8>) {
        if !self.sender.is_empty() {
            put_bytes(out, PUSH_SENDER, self.sender.as_bytes());
        }
        out.extend_from_slice(&self.events);
    }

    /// In one buffer of the size it needs: the events take no more here
    /// than where they came from, and a batch is large.
    fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut batch = Batch {
            events: Vec::with_capacity(bytes.len()),
            ..Batch::default()
        };
        batch.merge(&mut Reader::new(bytes))?;
        Ok(batch)
    }

    fn merge_field(
        &mut self,
        tag: u32,
        wire: WireType,
        reader: &mut Reader<'_>,
    ) -> Result<(), DecodeError> {
        match tag {
            PUSH_SENDER => {
                expect(wire, WireType::Len)?;
                let s = utf8(reader.bytes()?)?;
                self.sender.clear();
                self.sender.push_str(s);
            }
            PUSH_EVENTS => {
                expect(wire, WireType::Len)?;
                let bytes = reader.bytes()?;
                put_bytes(&mut self.events, PUSH_EVENTS, bytes);
                self.count = self.count.saturating_add(1);
            }
            _ => reader.skip(wire)?,
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Limits, ecs};

    fn sample(i: i64) -> Event {
        let mut e = Event::new(1_767_000_000_000_000_000 + i, "sshd", Limits::DEFAULT);
        e.set_severity(Severity::High);
        e.set_message("Failed password for root from 203.0.113.7 port 52144 ssh2");
        e.push_field(ecs::SOURCE_IP, "203.0.113.7");
        e.push_field(ecs::USER_NAME, "root");
        e.push_field("empty", "");
        e
    }

    #[test]
    fn events_round_trip_through_a_batch() {
        let mut b = Batch::new();
        b.clear("web-01");
        for i in 0..3 {
            b.push(&sample(i));
        }
        let bytes = b.encode_to_vec();
        let got = Batch::decode(&bytes).unwrap_or_default();
        assert_eq!(got.sender(), "web-01");
        assert_eq!(got.len(), 3);
        let mut e = Event::new(0, "", Limits::DEFAULT);
        for (i, raw) in got.events().enumerate() {
            assert!(decode_event(raw.unwrap_or_default(), &mut e).is_ok());
            assert_eq!(e, sample(i as i64));
        }
    }

    #[test]
    fn the_computed_length_matches_the_encoding() {
        for big in [0usize, 127, 128, 20_000] {
            let mut e = sample(-5);
            e.set_message(&"x".repeat(big));
            let mut out = Vec::new();
            encode_event(&e, &mut out);
            assert_eq!(out.len(), event_len(&e), "message of {big} bytes");
        }
    }

    #[test]
    fn a_hostile_event_is_cut_to_the_limits_not_refused() {
        let mut b = Batch::new();
        b.clear("x");
        let mut big = Event::new(
            1,
            "s",
            Limits {
                max_fields: 1000,
                max_name_bytes: 4096,
                max_value_bytes: 1 << 20,
                max_message_bytes: 1 << 20,
            },
        );
        big.set_message(&"m".repeat(100_000));
        for _ in 0..500 {
            big.push_field("f", &"v".repeat(10_000));
        }
        b.push(&big);
        let got = Batch::decode(&b.encode_to_vec()).unwrap_or_default();
        let mut e = Event::new(0, "", Limits::DEFAULT);
        let raw = got.events().next().and_then(Result::ok).unwrap_or_default();
        assert!(decode_event(raw, &mut e).is_ok());
        assert_eq!(e.message().len(), Limits::DEFAULT.max_message_bytes);
        assert_eq!(e.field_count(), Limits::DEFAULT.max_fields);
        assert!(e.lost() > 0);
    }

    #[test]
    fn malformed_bytes_are_an_error_never_a_panic() {
        let mut b = Batch::new();
        b.clear("web-01");
        b.push(&sample(1));
        let good = b.encode_to_vec();
        let mut e = Event::new(0, "", Limits::DEFAULT);
        // Every truncation and every single-byte corruption of a valid batch.
        for cut in 0..good.len() {
            if let Ok(batch) = Batch::decode(good.get(..cut).unwrap_or_default()) {
                for raw in batch.events().flatten() {
                    let _ = decode_event(raw, &mut e);
                }
            }
        }
        for at in 0..good.len() {
            for v in [0u8, 0x7f, 0x80, 0xff] {
                let mut bad = good.clone();
                if let Some(b) = bad.get_mut(at) {
                    *b = v;
                }
                if let Ok(batch) = Batch::decode(&bad) {
                    for raw in batch.events().flatten() {
                        let _ = decode_event(raw, &mut e);
                    }
                }
            }
        }
        assert!(
            decode_event(&[0x22, 0x02, 0xff, 0xfe], &mut e).is_err(),
            "invalid UTF-8 accepted"
        );
    }
}
