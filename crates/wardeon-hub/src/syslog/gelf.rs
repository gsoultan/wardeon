// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Datagrams that are no text yet: packed, in pieces, or both.
//!
//! Graylog's format is JSON. Over a connection, and in a datagram by itself,
//! it is a line like any other. But what sends it over UDP, as Docker does
//! unless told otherwise, packs each message and cuts one that is too long
//! for a packet into pieces. They come in any order and each may be lost, so
//! the ones of a message wait for each other, for five seconds and in no more
//! room than there is for them.

use std::net::IpAddr;
use std::time::{Duration, Instant};

use kinetio_http::compress::{InflateError, gunzip, inflate};

use super::MAX_LINE;

/// A piece begins with this, then the number of its message, which piece it
/// is and how many there are.
const PIECE: [u8; 2] = [0x1e, 0x0f];
const ID: usize = 8;
/// The most pieces of a message, as the format says.
const MAX_PIECES: u8 = 128;
/// The longest message, as it came and once it is unpacked.
const MAX_LONG: usize = 128 * 1024;
/// How many times as long as it came what is past [`MAX_LINE`] of it may
/// become. A log becomes 5 to 15 times as long, and nothing 1000 times but
/// what was made to keep the hub busy with little.
const MAX_GROWTH: usize = 32;
/// How much waits at most for other pieces, and of it from one address; and
/// how many messages that are not whole.
const MAX_WAITING: usize = 2 << 20;
const MAX_WAITING_EACH: usize = MAX_WAITING / 2;
const MAX_MESSAGES: usize = 256;
const MAX_MESSAGES_EACH: usize = MAX_MESSAGES / 2;
/// How long a piece waits for the others, as in Graylog.
const PATIENCE: Duration = Duration::from_secs(5);
/// Buffers kept for the next messages, and the largest of them.
const KEEP: usize = 8;
const KEEP_BYTES: usize = 16 * 1024;

/// What a datagram became.
#[derive(Debug, PartialEq, Eq)]
pub enum Came<'a> {
    /// A text, of which the end is missing if this is set.
    Text(&'a [u8], bool),
    /// A piece of a message that is not whole yet, or came before.
    Piece,
    /// Nothing that can be read.
    Broken,
}

/// A message of which some pieces came.
struct Message {
    from: IpAddr,
    id: [u8; ID],
    since: Instant,
    /// Where each piece is in `bytes`, and how many have not come.
    places: Vec<Option<(usize, usize)>>,
    missing: usize,
    bytes: Vec<u8>,
    /// It is longer than a message may be. Nothing of it is kept, and only
    /// its pieces are counted.
    too_long: bool,
}

/// The messages that are not whole, in the order their first piece came.
#[derive(Default)]
pub struct Pieces {
    waiting: Vec<Message>,
    /// Empty ones, to be used again.
    free: Vec<Message>,
    /// The last message that was, as it came and unpacked.
    whole: Vec<u8>,
    text: Vec<u8>,
}

/// Whether `datagram` is a piece or packed.
pub fn is_no_text(datagram: &[u8]) -> bool {
    datagram.starts_with(&PIECE) || packed(datagram).is_some()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Packed {
    Gzip,
    Zlib,
}

fn packed(bytes: &[u8]) -> Option<Packed> {
    match *bytes.first_chunk()? {
        [0x1f, 0x8b] => Some(Packed::Gzip),
        // The second byte makes the two a multiple of 31, and says that no
        // words were agreed on before.
        [0x78, b] if u16::from_be_bytes([0x78, b]).is_multiple_of(31) && b & 0x20 == 0 => {
            Some(Packed::Zlib)
        }
        _ => None,
    }
}

impl Pieces {
    /// Takes a datagram that [is no text](is_no_text). Calls `lost` with who
    /// sent it for each message that is given up to make room.
    pub fn take<'a>(
        &'a mut self,
        from: IpAddr,
        datagram: &'a [u8],
        now: Instant,
        lost: impl FnMut(IpAddr),
    ) -> Came<'a> {
        let Some(piece) = datagram.strip_prefix(&PIECE) else {
            return match packed(datagram) {
                // So may a line begin that is one.
                Some(Packed::Zlib) => match unpack(datagram, &mut self.text) {
                    Some(cut) => Came::Text(&self.text, cut),
                    None => Came::Text(datagram, false),
                },
                _ => read(datagram, &mut self.text),
            };
        };
        let Some((id, [which, of, piece @ ..])) = piece.split_first_chunk() else {
            return Came::Broken;
        };
        if which >= of || *of > MAX_PIECES {
            return Came::Broken;
        }
        let (which, of) = (usize::from(*which), usize::from(*of));
        let same = |m: &Message| m.from == from && m.id == *id && m.places.len() == of;
        let at = self.waiting.iter().position(same).unwrap_or_else(|| {
            let mut new = self.free.pop().unwrap_or_else(|| Message {
                from,
                id: *id,
                since: now,
                places: Vec::new(),
                missing: 0,
                bytes: Vec::new(),
                too_long: false,
            });
            (new.from, new.id, new.since, new.missing) = (from, *id, now, of);
            new.places.resize(of, None);
            self.waiting.push(new);
            self.waiting.len() - 1
        });
        let Some(m) = self.waiting.get_mut(at) else {
            return Came::Broken;
        };
        let Some(place @ None) = m.places.get_mut(which) else {
            // The network may bring one twice.
            return Came::Piece;
        };
        *place = Some((m.bytes.len(), piece.len()));
        m.bytes.extend_from_slice(piece);
        m.too_long |= m.bytes.len() > MAX_LONG;
        if m.too_long {
            m.bytes.clear();
        }
        m.missing -= 1;
        if m.missing > 0 {
            self.make_room(at, lost);
            return Came::Piece;
        }
        if m.too_long {
            self.end(at);
            return Came::Broken;
        }
        self.whole.clear();
        for (start, len) in m.places.iter().flatten() {
            let piece = m.bytes.get(*start..start + len).unwrap_or(&[]);
            self.whole.extend_from_slice(piece);
        }
        self.end(at);
        read(&self.whole, &mut self.text)
    }

    /// When a message is given up, if one waits.
    pub fn until(&self) -> Option<Instant> {
        self.waiting.first().map(|m| m.since + PATIENCE)
    }

    /// Gives up the messages whose pieces did not come in time.
    pub fn expire(&mut self, now: Instant, mut lost: impl FnMut(IpAddr)) {
        while self.until().is_some_and(|t| t <= now) {
            lost(self.end(0));
        }
    }

    /// Gives up messages, the oldest first and not the one at `at`, until
    /// there is no more than may wait.
    fn make_room(&mut self, mut at: usize, mut lost: impl FnMut(IpAddr)) {
        let Some(from) = self.waiting.get(at).map(|m| m.from) else {
            return;
        };
        loop {
            let (mut all, mut each, mut count) = (0, 0, 0);
            for m in &self.waiting {
                all += m.bytes.len();
                if m.from == from {
                    (each, count) = (each + m.bytes.len(), count + 1);
                }
            }
            let own = each > MAX_WAITING_EACH || count > MAX_MESSAGES_EACH;
            if !own && all <= MAX_WAITING && self.waiting.len() <= MAX_MESSAGES {
                return;
            }
            let mut others = self.waiting.iter().enumerate();
            let oldest = others.find(|(i, m)| *i != at && (!own || m.from == from));
            let Some((oldest, _)) = oldest else { return };
            lost(self.end(oldest));
            at -= usize::from(oldest < at);
        }
    }

    /// Ends the message at `at`, and says who sent it.
    fn end(&mut self, at: usize) -> IpAddr {
        let mut m = self.waiting.remove(at);
        let from = m.from;
        if self.free.len() < KEEP && m.bytes.capacity() <= KEEP_BYTES {
            m.bytes.clear();
            m.places.clear();
            m.too_long = false;
            self.free.push(m);
        }
        from
    }
}

/// Reads a whole message, with `into` for what was in it if it is packed.
fn read<'a>(whole: &'a [u8], into: &'a mut Vec<u8>) -> Came<'a> {
    if packed(whole).is_none() {
        return Came::Text(whole, false);
    }
    match unpack(whole, into) {
        Some(cut) => Came::Text(into, cut),
        None => Came::Broken,
    }
}

/// Unpacks `bytes` into `into`, and says if there was more than that may be.
/// `None` if they are broken.
fn unpack(bytes: &[u8], into: &mut Vec<u8>) -> Option<bool> {
    into.clear();
    let most = MAX_LONG.min(MAX_LINE + MAX_GROWTH * bytes.len());
    let done = match packed(bytes)? {
        Packed::Gzip => gunzip(bytes, into, most),
        // The sum at the end is not looked at: each datagram had one.
        Packed::Zlib => inflate(bytes.get(2..)?, into, most).map(drop),
    };
    match done {
        Ok(()) => Some(false),
        Err(InflateError::TooLarge) => Some(true),
        Err(InflateError::Corrupt) => None,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
pub mod tests {
    use kinetio_http::compress::{Deflater, gzip};

    use super::*;

    const A: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1));
    const B: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 2));

    pub fn zipped(text: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        gzip(&mut Deflater::new(), text, &mut out);
        out
    }

    fn zlib(text: &[u8]) -> Vec<u8> {
        let mut out = vec![0x78, 0x9c];
        Deflater::new().compress(text, &mut out);
        out.extend_from_slice(&[0; 4]);
        out
    }

    /// The pieces of `message`, of `size` bytes each.
    pub fn cut(id: u64, message: &[u8], size: usize) -> Vec<Vec<u8>> {
        let of = u8::try_from(message.len().div_ceil(size)).unwrap();
        let pieces = (0..of).zip(message.chunks(size)).map(|(i, piece)| {
            let id = id.to_be_bytes();
            [&PIECE[..], &id, &[i, of], piece].concat()
        });
        pieces.collect()
    }

    /// What is given back for a datagram of `from`, and who lost how many
    /// before.
    fn take(p: &mut Pieces, from: IpAddr, datagram: &[u8]) -> (Option<String>, Vec<IpAddr>) {
        let mut lost = Vec::new();
        let came = p.take(from, datagram, Instant::now(), |a| lost.push(a));
        let text = match came {
            Came::Text(t, false) => Some(String::from_utf8(t.to_vec()).unwrap()),
            Came::Text(_, true) => Some("cut".to_owned()),
            Came::Piece => None,
            Came::Broken => Some("broken".to_owned()),
        };
        (text, lost)
    }

    fn text(s: &str) -> (Option<String>, Vec<IpAddr>) {
        (Some(s.to_owned()), Vec::new())
    }

    const NOTHING: (Option<String>, Vec<IpAddr>) = (None, Vec::new());

    #[test]
    fn a_message_is_read_however_it_is_packed_and_cut() {
        let message = r#"{"version":"1.1","short_message":"gr\u00fc\u00df","_a":"b"}"#.repeat(9);
        let mut p = Pieces::default();
        for whole in [
            message.clone().into_bytes(),
            zipped(message.as_bytes()),
            zlib(message.as_bytes()),
        ] {
            if is_no_text(&whole) {
                assert_eq!(take(&mut p, A, &whole), text(&message));
            }
            for size in [whole.len(), whole.len() / 2, 20] {
                let mut pieces = cut(7, &whole, size);
                assert!(pieces.iter().all(|p| is_no_text(p)));
                // In any order, and some of them twice.
                for turn in 0..3 {
                    let last = pieces.pop().unwrap();
                    for piece in &pieces {
                        assert_eq!(take(&mut p, A, piece), NOTHING);
                        assert_eq!(take(&mut p, A, piece), NOTHING);
                        // Of somebody else, who uses the same number.
                        assert_eq!(take(&mut p, B, piece), NOTHING);
                    }
                    assert_eq!(take(&mut p, A, &last), text(&message), "{size} {turn}");
                    if !pieces.is_empty() {
                        assert_eq!(take(&mut p, B, &last), text(&message));
                    }
                    pieces.insert(0, last);
                }
                assert!(p.waiting.is_empty() && p.free.len() <= KEEP);
            }
        }
    }

    #[test]
    fn a_line_that_looks_packed_is_a_line() {
        let mut p = Pieces::default();
        // `x^` is how zlib begins when it is told to be quick.
        for line in ["x^2 is a square", "x\u{1}", "x"] {
            let came = if is_no_text(line.as_bytes()) {
                take(&mut p, A, line.as_bytes())
            } else {
                text(line)
            };
            assert_eq!(came, text(line));
        }
        assert!(is_no_text(b"x^2") && !is_no_text(b"xy") && !is_no_text(b""));
        assert!(!is_no_text(b"x y"), "it would need words agreed on before");
        // An error of the program, and no line.
        let broken = zipped(b"hello").get(..9).unwrap().to_vec();
        assert_eq!(take(&mut p, A, &broken), text("broken"));
        for piece in cut(1, &broken, 5) {
            let (came, _) = take(&mut p, A, &piece);
            assert!(came.is_none() || came.as_deref() == Some("broken"));
        }
        for piece in [&b"\x1e\x0f"[..], b"\x1e\x0f1234567", b"\x1e\x0f12345678\0"] {
            assert_eq!(take(&mut p, A, piece), text("broken"));
        }
        // More pieces than there are, or may be.
        for (which, of) in [(0, 0), (1, 1), (5, 3), (0, 129), (200, 255)] {
            let piece = [&PIECE[..], b"12345678", &[which, of], b"x"].concat();
            assert_eq!(take(&mut p, A, &piece), text("broken"), "{which} of {of}");
        }
        assert!(p.waiting.is_empty());
    }

    #[test]
    fn a_message_is_given_up_after_five_seconds() {
        let mut p = Pieces::default();
        let start = Instant::now();
        let later = |secs| start + Duration::from_secs(secs);
        let mut lost = Vec::new();
        assert_eq!(p.until(), None);
        for (secs, from, id) in [(0, A, 1), (2, B, 2), (3, A, 3)] {
            let piece = cut(id, b"abcdef", 2).remove(0);
            let came = p.take(from, &piece, later(secs), |a| lost.push(a));
            assert_eq!(came, Came::Piece);
        }
        assert_eq!(p.until(), Some(later(5)));
        p.expire(later(4), |a| lost.push(a));
        assert!(lost.is_empty());
        p.expire(later(7), |a| lost.push(a));
        assert_eq!(lost, [A, B]);
        assert_eq!(p.until(), Some(later(8)));
        // The others are still waited for.
        let pieces = cut(3, b"abcdef", 2);
        for (i, piece) in pieces.iter().enumerate().skip(1) {
            let came = p.take(A, piece, later(7), |a| lost.push(a));
            let whole = Came::Text(b"abcdef", false);
            assert_eq!(came, if i == 2 { whole } else { Came::Piece });
        }
        assert_eq!((p.until(), lost.len()), (None, 2));
        // What many of them took is given back, and the rest is empty.
        for id in 0..100 {
            let piece = cut(id, b"abcdef", 2).remove(0);
            p.take(A, &piece, start, |a| lost.push(a));
        }
        p.expire(later(5), |a| lost.push(a));
        assert_eq!((p.waiting.len(), lost.len(), p.free.len()), (0, 102, KEEP));
        let empty = |m: &Message| m.bytes.is_empty() && m.places.is_empty();
        assert!(p.free.iter().all(empty));
    }

    /// Whoever sends the beginnings of messages and never their ends takes
    /// room, but no more than there is for it, and nobody else's.
    #[test]
    fn what_waits_is_bounded_and_the_oldest_of_who_has_most_goes_first() {
        let held = |p: &Pieces| p.waiting.iter().map(|m| m.bytes.len()).sum::<usize>();
        let mut p = Pieces::default();
        let first = cut(0, b"abcd", 2);
        assert_eq!(take(&mut p, B, first.first().unwrap()), NOTHING);
        let (mut lost, mut sent) = (0, 0);
        // Many small ones, and then few that are large.
        for (many, size) in [(1000, 2), (200, 30_000)] {
            for id in 0..many {
                let piece = cut(
                    1000 * size + id,
                    &vec![b'x'; 2 * size as usize],
                    size as usize,
                );
                let (came, of) = take(&mut p, A, piece.first().unwrap());
                assert_eq!(came, None);
                assert!(of.iter().all(|a| *a == A));
                (lost, sent) = (lost + of.len(), sent + 1);
                assert!(p.waiting.len() <= MAX_MESSAGES_EACH + 1);
                assert!(held(&p) <= MAX_WAITING_EACH + 2);
            }
        }
        assert_eq!(p.waiting.len() - 1 + lost, sent);
        assert!(held(&p) > MAX_WAITING_EACH - 30_000);
        assert_eq!(take(&mut p, B, first.last().unwrap()), text("abcd"));
        // Many senders, each with one.
        for size in [20_000, 2] {
            let (mut p, mut lost) = (Pieces::default(), 0);
            for n in 0..2000_u16 {
                let [a, b] = n.to_be_bytes();
                let from = IpAddr::from([10, 1, a, b]);
                let piece = cut(1, &vec![b'x'; 2 * size], size).remove(0);
                lost += take(&mut p, from, &piece).1.len();
                assert!(held(&p) <= MAX_WAITING && p.waiting.len() <= MAX_MESSAGES);
            }
            assert_eq!(p.waiting.len() + lost, 2000);
        }
        assert!(p.free.len() <= KEEP, "{}", p.free.len());
        assert!(p.free.iter().all(|m| m.bytes.capacity() <= KEEP_BYTES));
    }

    #[test]
    fn room_for_a_message_is_never_made_by_giving_it_up() {
        let mut p = Pieces::default();
        let big = vec![b'x'; 100_000];
        let begins = |p: &mut Pieces, id| take(p, A, cut(id, b"ab", 1).first().unwrap());
        // Three that are older, the one, and ten that are large.
        for id in 0..3 {
            assert_eq!(begins(&mut p, id), NOTHING);
        }
        let of = |which, part: &[u8]| {
            let id = 3_u64.to_be_bytes();
            [&PIECE[..], &id, &[which, 3], part].concat()
        };
        assert_eq!(take(&mut p, A, &of(0, b"w")), NOTHING);
        for id in 10..20 {
            let piece = cut(id, &big.repeat(2), big.len()).remove(0);
            assert_eq!(take(&mut p, A, &piece), NOTHING);
        }
        let (came, lost) = take(&mut p, A, &of(1, &big));
        assert_eq!((came, lost.len()), (None, 4));
        let (came, _) = take(&mut p, A, &of(2, b"!"));
        assert_eq!(came.map(|t| t.len()), Some(big.len() + 2));
        assert_eq!(p.waiting.len(), 9);
        // One that uses the number of another, but has more pieces, is another.
        assert_eq!(take(&mut p, B, cut(7, b"abc", 1).first().unwrap()), NOTHING);
        let [a, b] = <[_; 2]>::try_from(cut(7, b"de", 1)).unwrap();
        assert_eq!(take(&mut p, B, &a), NOTHING);
        assert_eq!(take(&mut p, B, &b), text("de"));
    }

    #[test]
    fn a_message_that_is_too_long_is_lost_once_and_one_that_grows_is_cut() {
        let mut p = Pieces::default();
        let pieces = cut(1, &vec![b'x'; 40 * 8192], 8192);
        let (last, pieces) = pieces.split_last().unwrap();
        for piece in pieces {
            assert_eq!(take(&mut p, A, piece), NOTHING);
            assert!(p.waiting.iter().all(|m| m.bytes.len() <= MAX_LONG));
        }
        assert_eq!(take(&mut p, A, last), text("broken"));
        assert!(p.waiting.is_empty());
        // Its room is as good as new.
        for piece in cut(2, b"abcd", 2) {
            let (came, _) = take(&mut p, A, &piece);
            assert!(came.is_none() || came.as_deref() == Some("abcd"));
        }
        // A thousand times as much as it came as.
        for whole in [zipped(&vec![b'x'; 50 << 20]), zlib(&vec![b'x'; 50 << 20])] {
            assert!(whole.len() < 60_000);
            assert_eq!(take(&mut p, A, &whole), text("cut"));
            assert!(p.text.len() <= MAX_LONG && p.text.len() > MAX_LONG - 300);
            assert!(p.text.capacity() <= 2 * MAX_LONG);
        }
        // What is little when it comes is not much then either, but always as
        // much as an event holds.
        let whole = zipped(&[b'x'; MAX_LINE]);
        assert!(whole.len() < 100);
        let (came, _) = take(&mut p, A, &whole);
        assert_eq!(came.map(|t| t.len()), Some(MAX_LINE));
        assert_eq!(take(&mut p, A, &zipped(&[b'x'; 2 * MAX_LINE])), text("cut"));
        assert!(p.text.len() < MAX_LINE + 4096);
    }

    #[test]
    fn nonsense_is_taken_in_bounded_room() {
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let (good, mut p) = (zipped(&b"{\"a\":1}".repeat(50)), Pieces::default());
        for _ in 0..30_000 {
            let mut all = match next() % 3 {
                0 => good.clone(),
                1 => zlib(b"hello hello hello"),
                _ => {
                    let (which, of) = ((next() % 9) as u8, (next() % 9) as u8);
                    let id = [(next() % 4) as u8; ID];
                    [&PIECE[..], &id, &[which, of], &good].concat()
                }
            };
            for _ in 0..next() % 4 {
                let at = usize::try_from(next()).unwrap() % all.len();
                *all.get_mut(at).unwrap() = (next() % 256) as u8;
            }
            all.truncate(usize::try_from(next()).unwrap() % (2 * all.len()));
            if is_no_text(&all) {
                let came = p.take(A, &all, Instant::now(), |_| {});
                assert!(!matches!(came, Came::Text(t, _) if t.len() > MAX_LONG));
            }
        }
    }
}
