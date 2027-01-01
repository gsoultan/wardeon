// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Where one line ends and the next begins in what comes over a connection.
//!
//! There are two ways (RFC 6587) and no device says which it uses. Most end a
//! line with a line feed, some with a zero byte. The others write before each
//! line how many bytes it has, as in `34 <134>`. How a connection begins
//! settles it for all of it: settling it again for each line would let whoever
//! gets a line feed and a number into a line swallow the next one.

use crate::syslog::MAX_LINE;

/// The most one line may say it has. What is past [`MAX_LINE`] is thrown
/// away, and a number past this is no length.
const MAX_LENGTH: usize = 1 << 20;
const DIGITS: usize = 7;
/// Room for a line and its length, kept between lines.
const KEEP: usize = 4 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum How {
    /// Nothing has come yet.
    Unknown,
    /// Each line ends with a line feed or a zero byte.
    Ended,
    /// Each line has its length before it.
    Counted,
}

/// What to throw away before the next line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Skip {
    Nothing,
    /// The rest of a line that was too long, up to its end.
    Line,
    /// So many bytes.
    Bytes(usize),
}

/// The lines of one connection.
pub struct Frames {
    how: How,
    skip: Skip,
    /// The beginning of a line of which the rest has not come.
    rest: Vec<u8>,
    /// How much of it is known to hold no end, so that a line that comes byte
    /// by byte is not looked through again for each.
    looked: usize,
}

impl Frames {
    pub fn new() -> Frames {
        Frames {
            how: How::Unknown,
            skip: Skip::Nothing,
            rest: Vec::new(),
            looked: 0,
        }
    }

    /// Gives `each` every line that is whole with `bytes`, and whether it was
    /// too long and is cut. Keeps the beginning of the next one.
    pub fn take(&mut self, bytes: &[u8], mut each: impl FnMut(&[u8], bool)) {
        if self.rest.is_empty() {
            let used = self.lines(bytes, &mut each);
            self.rest
                .extend_from_slice(bytes.get(used..).unwrap_or(&[]));
            return;
        }
        self.rest.extend_from_slice(bytes);
        let mut all = std::mem::take(&mut self.rest);
        let used = self.lines(&all, &mut each);
        all.drain(..used.min(all.len()));
        if all.is_empty() && all.capacity() > KEEP {
            all = Vec::new();
        }
        self.rest = all;
    }

    /// Whether the beginning of a line waits for its end, which may have been
    /// all there is of it: some devices send a line and then its end with the
    /// next one, or none at all.
    pub fn waits(&self) -> bool {
        self.how == How::Ended && !self.rest.is_empty()
    }

    /// Gives `each` what has come of a line whose end does not come. One that
    /// said how long it is is cut.
    pub fn end(&mut self, mut each: impl FnMut(&[u8], bool)) {
        let counted = self.how == How::Counted;
        let line = match length(&self.rest) {
            Length::Is(head, _) if counted => self.rest.get(head..).unwrap_or(&[]),
            _ => &self.rest,
        };
        give(line, counted, &mut each);
        // Its end may still come, and is then a line with nothing in it.
        self.rest.clear();
        self.looked = 0;
    }

    /// Takes the whole lines `all` begins with, and says how many bytes they
    /// are. Less than a line and its length is left.
    fn lines(&mut self, all: &[u8], each: &mut impl FnMut(&[u8], bool)) -> usize {
        let mut at = 0;
        while let Some(left) = all.get(at..).filter(|l| !l.is_empty()) {
            if self.how == How::Unknown {
                self.how = match length(left) {
                    // `2027 Jan 1` begins a line and not one of 2027 bytes:
                    // after a length comes the priority.
                    Length::Is(head, _) => match left.get(head) {
                        Some(b'<') => How::Counted,
                        Some(_) => How::Ended,
                        None => return at,
                    },
                    Length::MayBe => return at,
                    Length::Not => How::Ended,
                };
            }
            let used = match self.skip {
                Skip::Bytes(n) => {
                    let gone = n.min(left.len());
                    let more = n - gone;
                    self.skip = if more == 0 {
                        Skip::Nothing
                    } else {
                        Skip::Bytes(more)
                    };
                    Some(gone)
                }
                Skip::Line => {
                    let end = end(left);
                    if end.is_some() {
                        self.skip = Skip::Nothing;
                    }
                    Some(end.map_or(left.len(), |e| e + 1))
                }
                Skip::Nothing if self.how == How::Counted => self.counted(left, each),
                Skip::Nothing => self.ended(left, each),
            };
            match used {
                Some(n) => at += n,
                None => break,
            }
        }
        at
    }

    /// Takes a line that ends, or `None` if its end has not come.
    fn ended(&mut self, left: &[u8], each: &mut impl FnMut(&[u8], bool)) -> Option<usize> {
        let looked = std::mem::take(&mut self.looked);
        if let Some(e) = end(left.get(looked..).unwrap_or(&[])).map(|e| looked + e) {
            let line = left.get(..e).unwrap_or(&[]);
            give(line, line.len() > MAX_LINE, each);
            return Some(e + 1);
        }
        if left.len() <= MAX_LINE {
            self.looked = left.len();
            return None;
        }
        give(left, true, each);
        self.skip = Skip::Line;
        Some(left.len())
    }

    /// Takes a line with its length before it, or `None` if it has not all
    /// come.
    fn counted(&mut self, left: &[u8], each: &mut impl FnMut(&[u8], bool)) -> Option<usize> {
        // Some end a line as well as counting it, and do not count the end.
        if left.first().is_some_and(|b| matches!(b, b'\n' | b'\r' | 0)) {
            return Some(1);
        }
        let (head, n) = match length(left) {
            Length::Is(head, n) => (head, n),
            Length::MayBe => return None,
            Length::Not => {
                // It lost count, or never counted. The lines may still be
                // told apart by their ends.
                self.how = How::Ended;
                return Some(0);
            }
        };
        let line = left.get(head..).unwrap_or(&[]);
        if let Some(line) = line.get(..n) {
            give(line, n > MAX_LINE, each);
            return Some(head + n);
        }
        if line.len() <= MAX_LINE {
            return None;
        }
        give(line, true, each);
        self.skip = Skip::Bytes(n - line.len());
        Some(left.len())
    }
}

/// Gives `each` a line, unless there is nothing in it.
fn give(line: &[u8], cut: bool, each: &mut impl FnMut(&[u8], bool)) {
    let line = trim(line.get(..MAX_LINE).unwrap_or(line));
    if !line.is_empty() {
        each(line, cut);
    }
}

/// `line` without the line feeds, returns and zero bytes around it, which are
/// how it was sent and not what it says.
pub fn trim(line: &[u8]) -> &[u8] {
    let of_it = |b: &u8| !matches!(b, b'\n' | b'\r' | 0);
    let (first, last) = (line.iter().position(of_it), line.iter().rposition(of_it));
    first
        .zip(last)
        .and_then(|(a, b)| line.get(a..=b))
        .unwrap_or(&[])
}

/// Where a line ends.
fn end(bytes: &[u8]) -> Option<usize> {
    bytes.iter().position(|b| matches!(b, b'\n' | 0))
}

/// What something begins with.
enum Length {
    /// A length: how many bytes it and the space take, and what it is.
    Is(usize, usize),
    /// As many digits as there are.
    MayBe,
    Not,
}

fn length(bytes: &[u8]) -> Length {
    let digits = bytes.iter().take(DIGITS + 1);
    let digits = digits.take_while(|b| b.is_ascii_digit()).count();
    let number = bytes.get(..digits).unwrap_or(&[]);
    if digits == 0 || digits > DIGITS || number.starts_with(b"0") {
        return Length::Not;
    }
    let n = number.iter().fold(0, |n, d| n * 10 + usize::from(d - b'0'));
    match bytes.get(digits) {
        None => Length::MayBe,
        Some(b' ') if n <= MAX_LENGTH => Length::Is(digits + 1, n),
        Some(_) => Length::Not,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// The lines in `all` if it comes `at_once` bytes at a time, and then
    /// ends.
    fn lines(all: &[u8], at_once: usize) -> Vec<(String, bool)> {
        let mut f = Frames::new();
        let mut got = Vec::new();
        let text = |l: &[u8]| String::from_utf8_lossy(l).into_owned();
        for part in all.chunks(at_once) {
            f.take(part, |l, cut| got.push((text(l), cut)));
            assert!(f.rest.len() <= MAX_LINE + DIGITS + 2);
        }
        f.end(|l, cut| got.push((text(l), cut)));
        got
    }

    /// However it is cut up on the way, it is the same lines.
    fn always(all: &[u8], want: &[(&str, bool)]) {
        let want: Vec<_> = want.iter().map(|(l, c)| ((*l).to_owned(), *c)).collect();
        for at_once in [1, 2, 3, 5, 7, 64, 1000, 8192, all.len()] {
            assert_eq!(lines(all, at_once), want, "{at_once} at once");
        }
    }

    #[test]
    fn a_line_ends_where_its_sender_ends_it() {
        let two = [("<134>one", false), ("<134>two", false)];
        always(b"<134>one\n<134>two\n", &two);
        always(b"<134>one\r\n<134>two\r\n", &two);
        always(b"<134>one\0<134>two\0", &two);
        always(b"\n\n<134>one\n\n\n<134>two", &two);
        always(b"8 <134>one8 <134>two", &two);
        always(b"8 <134>one\n8 <134>two\n", &two);
        always(b"9 <134>one\n10 <134>two\r\n", &two);
        let both = [("<134>one\nstill one", false), ("<134>two", false)];
        always(b"18 <134>one\nstill one8 <134>two", &both);
    }

    /// A number in a line, written there by whoever the line is about, must
    /// not make the rest of the connection one line.
    #[test]
    fn what_a_line_says_never_changes_where_it_ends() {
        always(
            b"<134>user \n999999 <134>x\n<134>failed login\n",
            &[
                ("<134>user ", false),
                ("999999 <134>x", false),
                ("<134>failed login", false),
            ],
        );
        for date in [
            "2027 Jan 1 login",
            "2027-01-01 login",
            "1 login",
            "20270101 x",
        ] {
            let all = format!("{date}\nnext\n");
            always(all.as_bytes(), &[(date, false), ("next", false)]);
        }
        // One that loses count is still read, each line after another.
        always(
            b"8 <134>oneX8 <134>two\n<134>three\n",
            &[
                ("<134>one", false),
                ("X8 <134>two", false),
                ("<134>three", false),
            ],
        );
        always(b"12", &[("12", false)]);
        always(b"12 ", &[("12 ", false)]);
        always(b"12 <134>", &[("<134>", true)]);
    }

    #[test]
    fn a_line_that_is_too_long_is_cut_and_only_that_one() {
        for size in [MAX_LINE - 1, MAX_LINE, MAX_LINE + 1, 3 * MAX_LINE, 1 << 20] {
            let long = format!("<134>{}", "x".repeat(size - 5));
            let cut = size > MAX_LINE;
            let want = [
                (long.get(..MAX_LINE).unwrap_or(&long), cut),
                ("<134>next", false),
            ];
            always(format!("{long}\n<134>next\n").as_bytes(), &want);
            always(format!("{size} {long}9 <134>next").as_bytes(), &want);
        }
        // Room for a long one is not kept until the next.
        let mut f = Frames::new();
        f.take(&[b'x'; 10_000], |_, _| {});
        f.take(b"\n", |l, _| assert_eq!(l.len(), 10_000));
        assert!(f.rest.capacity() <= KEEP, "{}", f.rest.capacity());
        // Longer than any length: not one.
        let all = format!("{} <134>x\n<134>y\n", (1 << 20) + 1);
        let first = all.lines().next().unwrap();
        always(all.as_bytes(), &[(first, false), ("<134>y", false)]);
    }

    #[test]
    fn a_line_without_an_end_is_taken_when_nothing_more_comes() {
        let mut f = Frames::new();
        let mut got = Vec::new();
        f.take(b"<134>one", |_, _| got.push(b"too early".to_vec()));
        assert!(f.waits());
        f.end(|l, _| got.push(l.to_vec()));
        assert!(!f.waits());
        // Its end comes with the next.
        f.take(b"\n<134>two", |l, _| got.push(l.to_vec()));
        f.end(|l, _| got.push(l.to_vec()));
        // And the ends in what comes after are all seen.
        f.take(b"a\nbc\n", |l, _| got.push(l.to_vec()));
        let want = ["<134>one", "<134>two", "a", "bc"];
        assert_eq!(got, want.map(|l| l.as_bytes().to_vec()));
        // The rest of a counted line comes, however long it takes.
        let mut f = Frames::new();
        f.take(b"8 <134>", |_, _| {});
        assert!(!f.waits());
    }

    /// Whatever comes, nothing panics, no line is longer than it may be, and
    /// little is kept.
    #[test]
    fn nonsense_is_taken_in_bounded_room() {
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        const PARTS: [&[u8]; 10] = [
            b"<134>",
            b"\n",
            b"\0",
            b"17 ",
            b"1048576 <",
            b"99999999 ",
            b"0 ",
            b"\xff\xfe",
            b" ",
            b"9",
        ];
        for _ in 0..3000 {
            let mut f = Frames::new();
            for _ in 0..next() % 40 {
                let mut part = Vec::new();
                for _ in 0..next() % 20 {
                    let at = usize::try_from(next() % 10).unwrap();
                    part.extend_from_slice(PARTS.get(at).unwrap());
                    if next().is_multiple_of(50) {
                        part.resize(part.len() + 9000, b'x');
                    }
                }
                f.take(&part, |l, _| assert!(!l.is_empty() && l.len() <= MAX_LINE));
                assert!(f.rest.len() <= MAX_LINE + DIGITS + 2);
            }
            f.end(|l, _| assert!(!l.is_empty() && l.len() <= MAX_LINE));
        }
    }
}
