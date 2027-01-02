// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Reads JSON as programs log it, member by member and without allocating.
//!
//! It takes more than JSON allows wherever whoever attacks can choose what is
//! in a text: nginx writes `\x22` for a quote it was sent, and half of a
//! surrogate pair, a raw tab or a byte that is no character must not hide the
//! line they are in. What holds the text together has to be right.

/// How deep objects are followed. One further down is given as it is written.
const DEPTH: usize = 12;
/// How deep anything may be nested that is only passed over.
const MAX_DEPTH: usize = 128;

/// The value of a member. `'s` is how long a text that had to be changed
/// stays, and `'t` how long what was read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Value<'s, 't> {
    /// A string, as it reads.
    Text(&'s str),
    /// A number, as it is written.
    Number(&'t str),
    /// `true` or `false`.
    Bool(bool),
    /// `null`, or `NaN` and the like, which are no JSON.
    Nothing,
    /// An array, or an object that was not followed, as it is written.
    Raw(&'t str),
}

/// Why a text could not be read to its end. What came before was given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Broken {
    /// Where, in bytes from the start.
    pub at: usize,
    /// What is there instead.
    pub what: &'static str,
}

/// What [`object`] keeps between calls, so that it allocates nothing once
/// it has seen its longest names and texts.
#[derive(Debug, Default)]
pub struct Spare {
    name: String,
    value: String,
}

/// Reads the object `text` begins with and gives each member to `each`,
/// those of objects in it by their whole name: `source.ip` for
/// `{"source": {"ip": ...}}`. With `flat` objects in it are given as they are
/// written instead. Returns what follows the object.
///
/// # Errors
/// If it is no object, or not a whole one.
pub fn object<'t>(
    text: &'t str,
    flat: bool,
    spare: &mut Spare,
    mut each: impl FnMut(&str, Value<'_, 't>),
) -> Result<&'t str, Broken> {
    let Spare { name, value } = spare;
    name.clear();
    let mut r = Reader { text, at: 0 };
    r.expect(b'{', "an object begins with {")?;
    // How long the name was where each object that is open began.
    let mut open = [0usize; DEPTH];
    let mut deep = 1;
    let mut first = true;
    while deep > 0 {
        let start = open.get(deep - 1).copied().unwrap_or(0);
        if r.take(b'}') {
            deep -= 1;
            first = false;
            continue;
        }
        if !std::mem::take(&mut first) {
            r.expect(b',', "a comma or } goes between members")?;
        }
        name.truncate(start);
        if start > 0 {
            name.push('.');
        }
        match r.string("a name in quotes goes here")? {
            Str::Plain(s) => name.push_str(s),
            Str::Escaped(s) => unescape(s, name),
        }
        r.expect(b':', "a colon goes after a name")?;
        if !flat && deep < DEPTH && r.peek() == Some(b'{') {
            r.at += 1;
            if let Some(o) = open.get_mut(deep) {
                *o = name.len();
            }
            deep += 1;
            first = true;
            continue;
        }
        match r.value()? {
            Read::Text(Str::Plain(s)) => each(name, Value::Text(s)),
            Read::Text(Str::Escaped(s)) => {
                value.clear();
                unescape(s, value);
                each(name, Value::Text(value));
            }
            Read::Other(v) => each(name, v),
        }
    }
    Ok(r.rest())
}

/// The first value in `text`, and what follows it. A string comes as it is
/// written, with its quotes: [`string`] reads it.
///
/// # Errors
/// If there is none, or not a whole one.
pub fn value(text: &str) -> Result<(&str, &str), Broken> {
    let mut r = Reader { text, at: 0 };
    r.peek();
    let start = r.at;
    r.value()?;
    Ok((text.get(start..r.at).unwrap_or(""), r.rest()))
}

/// Whether `text` is one object and nothing else, or as much of one as was
/// kept.
pub fn is_object(text: &str) -> bool {
    text.starts_with('{')
        && match value(text) {
            Ok((_, rest)) => rest.trim_start().is_empty(),
            Err(b) => b.at >= text.len(),
        }
}

/// Adds what the string `text` begins with reads to `into`.
///
/// # Errors
/// If it is no string, or not a whole one.
pub fn string(text: &str, into: &mut String) -> Result<(), Broken> {
    match (Reader { text, at: 0 }).string("a string in quotes goes here")? {
        Str::Plain(s) => into.push_str(s),
        Str::Escaped(s) => unescape(s, into),
    }
    Ok(())
}

/// The values of the array `text` is, each as it is written. Ends where the
/// array does, or is broken.
pub fn items(text: &str) -> impl Iterator<Item = Result<&str, Broken>> {
    let mut r = Reader { text, at: 0 };
    let mut state = Some(true);
    std::iter::from_fn(move || {
        let first = state.take()?;
        let mut next = || {
            if first {
                r.expect(b'[', "an array begins with [")?;
            }
            if r.take(b']') {
                return Ok(None);
            }
            if !first {
                r.expect(b',', "a comma or ] goes between values")?;
            }
            r.peek();
            let start = r.at;
            r.value()?;
            Ok(text.get(start..r.at))
        };
        let item = next().transpose()?;
        if item.is_ok() {
            state = Some(false);
        }
        Some(item)
    })
}

/// A string between its quotes.
enum Str<'t> {
    Plain(&'t str),
    /// It has a backslash in it.
    Escaped(&'t str),
}

enum Read<'t> {
    Text(Str<'t>),
    Other(Value<'t, 't>),
}

struct Reader<'t> {
    text: &'t str,
    at: usize,
}

impl<'t> Reader<'t> {
    fn left(&self) -> &'t [u8] {
        self.text.as_bytes().get(self.at..).unwrap_or_default()
    }

    fn rest(&self) -> &'t str {
        self.text.get(self.at..).unwrap_or("")
    }

    /// The next byte that is no space.
    fn peek(&mut self) -> Option<u8> {
        let left = self.left();
        let space = |b: &u8| matches!(b, b' ' | b'\t' | b'\n' | b'\r');
        let n = left.iter().take_while(|b| space(b)).count();
        self.at += n;
        left.get(n).copied()
    }

    fn take(&mut self, b: u8) -> bool {
        let is = self.peek() == Some(b);
        self.at += usize::from(is);
        is
    }

    fn expect(&mut self, b: u8, what: &'static str) -> Result<(), Broken> {
        if self.take(b) {
            Ok(())
        } else {
            Err(self.broken(what))
        }
    }

    fn broken(&self, what: &'static str) -> Broken {
        let what = if self.at >= self.text.len() {
            "it ends here"
        } else {
            what
        };
        Broken { at: self.at, what }
    }

    fn string(&mut self, what: &'static str) -> Result<Str<'t>, Broken> {
        self.expect(b'"', what)?;
        let start = self.at;
        let mut escaped = false;
        loop {
            let stop = self.left().iter().position(|b| matches!(b, b'"' | b'\\'));
            let Some(n) = stop else {
                self.at = self.text.len();
                return Err(self.broken(what));
            };
            self.at += n;
            if self.left().first() == Some(&b'"') {
                break;
            }
            // Whatever is escaped is not the end.
            escaped = true;
            self.at += 2;
        }
        let s = self.text.get(start..self.at).unwrap_or("");
        self.at += 1;
        Ok(if escaped {
            Str::Escaped(s)
        } else {
            Str::Plain(s)
        })
    }

    fn value(&mut self) -> Result<Read<'t>, Broken> {
        let what = "a value goes here";
        Ok(match self.peek() {
            Some(b'"') => Read::Text(self.string(what)?),
            Some(b'{' | b'[') => Read::Other(Value::Raw(self.nested()?)),
            Some(b) if b == b'-' || b == b'+' || b.is_ascii_alphanumeric() => {
                let word = |b: &u8| matches!(b, b'-' | b'+' | b'.') || b.is_ascii_alphanumeric();
                let n = self.left().iter().take_while(|b| word(b)).count();
                let s = self.rest().get(..n).unwrap_or("");
                let v = match s {
                    "true" | "True" => Value::Bool(true),
                    "false" | "False" => Value::Bool(false),
                    "null" | "None" | "NaN" | "Infinity" | "-Infinity" => Value::Nothing,
                    _ if is_number(s) => Value::Number(s),
                    _ => return Err(self.broken(what)),
                };
                self.at += n;
                Read::Other(v)
            }
            _ => return Err(self.broken(what)),
        })
    }

    /// Passes over the object or array that is next.
    fn nested(&mut self) -> Result<&'t str, Broken> {
        let start = self.at;
        // Which of those open are objects, the last one lowest.
        let (mut objects, mut deep) = (0u128, 0usize);
        loop {
            // Whether what comes next is the first in what is open.
            let mut first = false;
            if let Some(b @ (b'{' | b'[')) = self.peek() {
                if deep == MAX_DEPTH {
                    return Err(self.broken("nested too deep"));
                }
                self.at += 1;
                objects = objects << 1 | u128::from(b == b'{');
                deep += 1;
                first = true;
            } else {
                self.value()?;
            }
            // Ends what ends here, and goes on to the next value.
            loop {
                let object = objects & 1 == 1;
                if self.take(if object { b'}' } else { b']' }) {
                    objects >>= 1;
                    deep -= 1;
                    first = false;
                    if deep == 0 {
                        return Ok(self.text.get(start..self.at).unwrap_or(""));
                    }
                    continue;
                }
                if !first {
                    self.expect(b',', "a comma goes between values")?;
                }
                if object {
                    self.string("a name in quotes goes here")?;
                    self.expect(b':', "a colon goes after a name")?;
                }
                break;
            }
        }
    }
}

fn is_number(s: &str) -> bool {
    let digits = s.trim_start_matches('-');
    digits.starts_with(|c: char| c.is_ascii_digit())
        && digits
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E' | b'+' | b'-'))
}

/// Adds what `s` reads to `into`.
fn unescape(s: &str, into: &mut String) {
    let mut left = s;
    while let Some((plain, rest)) = left.split_once('\\') {
        into.push_str(plain);
        let mut all = rest.chars();
        let c = match all.next() {
            Some('n') => '\n',
            Some('t') => '\t',
            Some('r') => '\r',
            Some('b') => '\u{8}',
            Some('f') => '\u{c}',
            Some('u') => {
                let (c, after) = unit(rest);
                into.push(c);
                left = after;
                continue;
            }
            // As nginx writes a byte that is no letter.
            Some('x') if hex(rest, 1, 2).is_some() => {
                let c = hex(rest, 1, 2).and_then(char::from_u32);
                into.push(c.unwrap_or(char::REPLACEMENT_CHARACTER));
                left = rest.get(3..).unwrap_or("");
                continue;
            }
            Some(c @ ('"' | '\\' | '/')) => c,
            // No escape at all: both stay.
            Some(c) => {
                into.push('\\');
                c
            }
            None => break,
        };
        into.push(c);
        left = all.as_str();
    }
    into.push_str(left);
}

fn hex(s: &str, from: usize, len: usize) -> Option<u32> {
    let s = s.get(from..from + len)?;
    let all = s.bytes().all(|b| b.is_ascii_hexdigit());
    all.then(|| u32::from_str_radix(s, 16).ok()).flatten()
}

/// The character that `u` and its four digits say, with the pair it may be
/// the first half of, and what follows.
fn unit(s: &str) -> (char, &str) {
    let lost = char::REPLACEMENT_CHARACTER;
    let Some(a) = hex(s, 1, 4) else {
        return (lost, s.get(1..).unwrap_or(""));
    };
    let after = s.get(5..).unwrap_or("");
    if let Some(c) = char::from_u32(a) {
        return (c, after);
    }
    let low = after.strip_prefix("\\u").and_then(|_| hex(after, 2, 4));
    if let Some(b) = low.filter(|b| a < 0xdc00 && (0xdc00..0xe000).contains(b)) {
        let c = char::from_u32(0x1_0000 + ((a - 0xd800) << 10) + (b - 0xdc00));
        return (c.unwrap_or(lost), after.get(6..).unwrap_or(""));
    }
    (lost, after)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The members of `text` one after another, and what follows it.
    fn all(text: &str, flat: bool) -> Result<(String, String), Broken> {
        let mut out = String::new();
        let rest = object(text, flat, &mut Spare::default(), |name, v| {
            out.push_str(&format!("{name}={v:?};"));
        })?;
        Ok((out, rest.to_owned()))
    }

    fn members(text: &str) -> String {
        all(text, false).map_or_else(|e| format!("{e:?}"), |(m, _)| m)
    }

    #[test]
    fn members_by_their_whole_name() {
        assert_eq!(
            members(
                r#" { "a" : 1 , "b" : { "c" : "x", "d":{ } , "e":{"f":true}}, "g":null,"h":[1,{"i":2}]} "#
            ),
            r#"a=Number("1");b.c=Text("x");b.e.f=Bool(true);g=Nothing;h=Raw("[1,{\"i\":2}]");"#
        );
        assert_eq!(members("{}"), "");
        let (flat, rest) = all(r#"{"a":{"b":"}"},"c":"d"}{"e":1}"#, true).unwrap_or_default();
        assert_eq!(flat, r#"a=Raw("{\"b\":\"}\"}");c=Text("d");"#);
        assert_eq!(rest, r#"{"e":1}"#);
    }

    #[test]
    fn texts_as_they_read() {
        for (written, reads) in [
            (r"a\n\t\r\b\f\/\\\x", "a\n\t\r\u{8}\u{c}/\\\\x"),
            (r#"say \"hi\""#, "say \"hi\""),
            (r"\u00e9\u20ac", "é€"),
            (r"\ud83d\ude00!", "😀!"),
            // Halves of a pair, and digits that are none.
            (r"\ud83d", "\u{fffd}"),
            (r"\ud83dx", "\u{fffd}x"),
            (r"\ude00\ud83d", "\u{fffd}\u{fffd}"),
            (r"\ud83d\u0041", "\u{fffd}A"),
            (r"\u12", "\u{fffd}12"),
            (r"\u+123", "\u{fffd}+123"),
            // As nginx and others write a byte they were sent.
            (r"\x22\x3Cscript\x3e", "\"<script>"),
            (r"\xZZ", r"\xZZ"),
            (r"C:\Windows", r"C:\Windows"),
            ("tab\tand\nline", "tab\tand\nline"),
        ] {
            let mut s = String::from("+");
            assert_eq!(string(&format!("\"{written}\" rest"), &mut s), Ok(()));
            assert_eq!(s, format!("+{reads}"), "{written}");
            let in_object = format!("{{\"{written}\":\"{written}\"}}");
            let mut seen = 0;
            let rest = object(&in_object, false, &mut Spare::default(), |n, v| {
                assert_eq!((n, v), (reads, Value::Text(reads)), "{written}");
                seen += 1;
            });
            assert_eq!((rest, seen), (Ok(""), 1), "{written}");
        }
    }

    #[test]
    fn what_is_no_object_says_where_it_ends() {
        for (text, at, what) in [
            ("", 0, "it ends here"),
            ("x", 0, "an object begins with {"),
            ("[1]", 0, "an object begins with {"),
            ("{", 1, "it ends here"),
            ("{a:1}", 1, "a name in quotes goes here"),
            (r#"{"a" 1}"#, 5, "a colon goes after a name"),
            (r#"{"a":}"#, 5, "a value goes here"),
            (r#"{"a":1 "b":2}"#, 7, "a comma or } goes between members"),
            (r#"{"a":1,}"#, 7, "a name in quotes goes here"),
            (r#"{"a":one}"#, 5, "a value goes here"),
            (r#"{"a":"b"#, 7, "it ends here"),
            (r#"{"a":"b\"#, 8, "it ends here"),
            (r#"{"a":[1,2"#, 9, "it ends here"),
            (r#"{"a":[1 2]}"#, 8, "a comma goes between values"),
            (r#"{"a":[1}}"#, 7, "a comma goes between values"),
            (r#"{"a":{"b"]}}"#, 9, "a colon goes after a name"),
        ] {
            assert_eq!(
                all(text, false).map(|_| ()),
                Err(Broken { at, what }),
                "{text}"
            );
            let broken = value(text).map(|_| ());
            if text.starts_with('{') {
                // What is only passed over is read no other way.
                assert_eq!(broken.map_err(|b| b.at), Err(at), "{text}");
            }
        }
    }

    #[test]
    fn nothing_is_followed_or_passed_over_without_end() {
        let deep = |n: usize| format!("{}1{}", "{\"a\":".repeat(n), "}".repeat(n));
        assert_eq!(
            members(&deep(DEPTH)),
            format!("{}a=Number(\"1\");", "a.".repeat(DEPTH - 1))
        );
        assert!(members(&deep(DEPTH + 1)).contains("=Raw(\"{\\\"a\\\":1}\")"));
        assert!(is_object(&deep(MAX_DEPTH)));
        assert!(!is_object(&format!("{} ", deep(MAX_DEPTH + 1))));
        let lists = format!(
            "{{\"a\":{}{}}}",
            "[".repeat(MAX_DEPTH + 1),
            "]".repeat(MAX_DEPTH + 1)
        );
        assert!(members(&lists).contains("nested too deep"));
    }

    #[test]
    fn a_line_is_an_object_or_it_is_not() {
        for (text, is) in [
            ("{}", true),
            (r#"{"a":[{"b":"c"}]}  "#, true),
            // One that was cut off.
            (r#"{"a":"b","c":"d"#, true),
            ("{", true),
            (r#"{"a":"b"} 203.0.113.7 - -"#, false),
            (r#"{"a":"b"}{"a":"b"}"#, false),
            ("{not json}", false),
            (r#"{"a":"b" "#, true),
            ("[]", false),
            ("", false),
        ] {
            assert_eq!(is_object(text), is, "{text}");
        }
    }

    #[test]
    fn the_values_of_an_array() {
        let of = |s: &str| {
            let all: Result<Vec<_>, _> = items(s).collect();
            all.map(|v| v.join("|")).map_err(|b| b.at)
        };
        assert_eq!(of(" [ ]"), Ok(String::new()));
        assert_eq!(
            of(r#"[1, "a,b" ,{"c":[2]}, [3]]"#),
            Ok(r#"1|"a,b"|{"c":[2]}|[3]"#.into())
        );
        assert_eq!(of("[1,"), Err(3));
        assert_eq!(of("[1 2]"), Err(3));
        assert_eq!(of("1"), Err(0));
        // It ends where it is broken.
        assert_eq!(items("[1,x,2]").count(), 2);
    }

    /// Whatever arrives is read or refused, and both ways to read it agree.
    #[test]
    fn no_text_stops_it() {
        let good = r#"{"a":"\u00e9\x41\"","b":{"c":[1,-2.5e3,{"d":null}],"é":"ü"},"e":true}"#;
        let mut spare = Spare::default();
        let mut check = |text: &str| {
            let a = object(text, false, &mut spare, |_, _| {}).is_ok();
            assert_eq!(
                a,
                value(text).is_ok() && text.trim_start().starts_with('{'),
                "{text}"
            );
            items(text).for_each(drop);
        };
        for (i, _) in good.char_indices() {
            check(good.get(..i).unwrap_or(""));
            check(good.get(i..).unwrap_or(""));
            for c in ['"', '\\', '{', '}', '[', ']', ',', ':', 'x', '\u{1}', 'é'] {
                let (a, b) = good.split_at(i);
                let after = b.chars().next().map_or(0, char::len_utf8);
                check(&format!("{a}{c}{b}"));
                check(&format!("{a}{c}{}", b.get(after..).unwrap_or("")));
            }
        }
    }
}
