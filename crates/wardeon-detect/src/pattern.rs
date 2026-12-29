// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Sigma's string values: text with `*` and `?`, compared without case.
//!
//! Case is folded for ASCII letters only, as the common Sigma backends do
//! for logs; other letters compare exactly.

use std::fmt;

/// The longest text one pattern may hold.
pub const MAX_PATTERN_BYTES: usize = 1024;

/// The most `*` and `?` one pattern may hold.
const MAX_WILDCARDS: usize = 16;

/// How a pattern's text must sit in a value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Shape {
    /// The whole value.
    Equals,
    /// At its start.
    Prefix,
    /// At its end.
    Suffix,
    /// Anywhere.
    Contains,
    /// With wildcards inside: matched part by part.
    Glob,
}

/// A piece of a pattern with wildcards.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Part {
    /// This text.
    Text(String),
    /// `*`: anything, or nothing.
    Any,
    /// `?`: one character.
    One,
}

/// A string test, ready to run.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Pattern {
    shape: Shape,
    cased: bool,
    /// The text to find, in lower case unless `cased`; for a glob, its
    /// longest text, which any match must contain.
    text: String,
    /// Only for a glob.
    parts: Vec<Part>,
}

impl Pattern {
    /// Splits a Sigma value into text and wildcards. A backslash before
    /// `*`, `?` or another backslash makes that character plain text; any
    /// other backslash is itself.
    pub fn split(value: &str) -> Vec<Part> {
        let mut parts = Vec::new();
        let mut text = String::new();
        let mut chars = value.chars().peekable();
        while let Some(c) = chars.next() {
            match c {
                '\\' => match chars.peek() {
                    Some(&n @ ('*' | '?' | '\\')) => {
                        text.push(n);
                        chars.next();
                    }
                    _ => text.push('\\'),
                },
                '*' | '?' => {
                    if !text.is_empty() {
                        parts.push(Part::Text(std::mem::take(&mut text)));
                    }
                    // `**` means what `*` means.
                    if c == '?' {
                        parts.push(Part::One);
                    } else if parts.last() != Some(&Part::Any) {
                        parts.push(Part::Any);
                    }
                }
                c => text.push(c),
            }
        }
        if !text.is_empty() {
            parts.push(Part::Text(text));
        }
        parts
    }

    /// A pattern from its parts. `None` if the parts are a lone `*`, which
    /// every value matches.
    ///
    /// # Errors
    /// If the pattern is over a ceiling.
    pub fn new(mut parts: Vec<Part>, cased: bool) -> Result<Option<Pattern>, String> {
        parts.dedup_by(|a, b| *a == Part::Any && *b == Part::Any);
        let mut total = 0;
        for p in &mut parts {
            if let Part::Text(t) = p {
                if !cased {
                    t.make_ascii_lowercase();
                }
                total += t.len();
            }
        }
        if total > MAX_PATTERN_BYTES {
            return Err(format!("a value is longer than {MAX_PATTERN_BYTES} bytes"));
        }
        if parts.iter().filter(|p| !matches!(p, Part::Text(_))).count() > MAX_WILDCARDS {
            return Err(format!("a value has more than {MAX_WILDCARDS} wildcards"));
        }
        let (shape, text) = match parts.as_slice() {
            [] => (Shape::Equals, String::new()),
            [Part::Any] => return Ok(None),
            [Part::Text(t)] => (Shape::Equals, t.clone()),
            [Part::Text(t), Part::Any] => (Shape::Prefix, t.clone()),
            [Part::Any, Part::Text(t)] => (Shape::Suffix, t.clone()),
            [Part::Any, Part::Text(t), Part::Any] => (Shape::Contains, t.clone()),
            all => {
                let longest = all
                    .iter()
                    .filter_map(|p| match p {
                        Part::Text(t) => Some(t),
                        _ => None,
                    })
                    .max_by_key(|t| t.len())
                    .cloned()
                    .unwrap_or_default();
                (Shape::Glob, longest)
            }
        };
        if shape != Shape::Glob {
            parts = Vec::new();
        }
        Ok(Some(Pattern {
            shape,
            cased,
            text,
            parts,
        }))
    }

    /// How the text must sit in a value.
    pub fn shape(&self) -> Shape {
        self.shape
    }

    /// The text every match contains, in lower case unless the pattern is
    /// case-sensitive.
    pub fn text(&self) -> &str {
        &self.text
    }

    /// Whether `value` matches.
    pub fn matches(&self, value: &str) -> bool {
        let (v, t) = (value.as_bytes(), self.text.as_bytes());
        match self.shape {
            Shape::Equals => v.len() == t.len() && self.same(v, t),
            Shape::Prefix => v.get(..t.len()).is_some_and(|v| self.same(v, t)),
            Shape::Suffix => v
                .len()
                .checked_sub(t.len())
                .and_then(|at| v.get(at..))
                .is_some_and(|v| self.same(v, t)),
            Shape::Contains => t.is_empty() || v.windows(t.len()).any(|w| self.same(w, t)),
            Shape::Glob => self.glob(v),
        }
    }

    /// Whether the pattern matches given that its text is at `at` in
    /// `value`, up to case.
    pub(crate) fn matches_at(&self, value: &str, at: usize) -> bool {
        let (v, t) = (value.as_bytes(), self.text.as_bytes());
        let end = at + t.len();
        let placed = match self.shape {
            Shape::Equals => at == 0 && end == v.len(),
            Shape::Prefix => at == 0,
            Shape::Suffix => end == v.len(),
            Shape::Contains => true,
            Shape::Glob => return self.glob(v),
        };
        placed && v.get(at..end).is_some_and(|v| self.same(v, t))
    }

    fn same(&self, value: &[u8], text: &[u8]) -> bool {
        if self.cased {
            value == text
        } else {
            value.eq_ignore_ascii_case(text)
        }
    }

    /// Matches part by part, going back only to the last `*`: at most
    /// pattern times value steps, whatever the value holds.
    fn glob(&self, v: &[u8]) -> bool {
        let (mut p, mut at) = (0, 0);
        let mut back: Option<(usize, usize)> = None;
        loop {
            let step = match self.parts.get(p) {
                Some(Part::Any) => {
                    back = Some((p + 1, at));
                    p += 1;
                    continue;
                }
                Some(Part::One) => char_len(v, at),
                Some(Part::Text(t)) => v
                    .get(at..at + t.len())
                    .filter(|v| self.same(v, t.as_bytes()))
                    .map(<[u8]>::len),
                None if at == v.len() => return true,
                None => None,
            };
            if let Some(n) = step {
                at += n;
                p += 1;
                continue;
            }
            match back {
                Some((bp, bat)) if bat < v.len() => {
                    back = Some((bp, bat + 1));
                    (p, at) = (bp, bat + 1);
                }
                _ => return false,
            }
        }
    }
}

/// The length of the character starting at `at`, if one does.
fn char_len(v: &[u8], at: usize) -> Option<usize> {
    let first = *v.get(at)?;
    if first & 0xc0 == 0x80 {
        return None;
    }
    let more = v
        .iter()
        .skip(at + 1)
        .take_while(|b| *b & 0xc0 == 0x80)
        .count();
    Some(1 + more)
}

impl fmt::Display for Pattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let how = match self.shape {
            Shape::Equals => "is",
            Shape::Prefix => "starts with",
            Shape::Suffix => "ends with",
            Shape::Contains => "contains",
            Shape::Glob => {
                f.write_str("is like ")?;
                for p in &self.parts {
                    match p {
                        Part::Text(t) => f.write_str(t)?,
                        Part::Any => f.write_str("*")?,
                        Part::One => f.write_str("?")?,
                    }
                }
                return Ok(());
            }
        };
        write!(f, "{how} {}", self.text)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn p(s: &str) -> Pattern {
        Pattern::new(Pattern::split(s), false).unwrap().unwrap()
    }

    #[test]
    fn wildcards_choose_the_shape() {
        for (s, shape) in [
            ("a", Shape::Equals),
            ("", Shape::Equals),
            ("a*", Shape::Prefix),
            ("*a", Shape::Suffix),
            ("*a**", Shape::Contains),
            ("a*b", Shape::Glob),
            ("a?", Shape::Glob),
        ] {
            assert_eq!(p(s).shape(), shape, "{s}");
        }
        assert_eq!(Pattern::new(Pattern::split("**"), false), Ok(None));
    }

    #[test]
    fn a_backslash_makes_a_wildcard_plain() {
        assert_eq!(p(r"C:\Win\*.exe").text(), r"c:\win*.exe");
        assert!(p(r"C:\\*").matches(r"c:\windows"));
        assert!(p(r"\?").matches("?"));
        assert!(!p(r"\?").matches("x"));
    }

    #[test]
    fn matching_ignores_case_unless_asked() {
        assert!(p("Failed*").matches("fAILED password"));
        assert!(p("*PASS*").matches("Failed password"));
        assert!(!p("*pass").matches("password"));
        let cased = Pattern::new(Pattern::split("*Pass*"), true)
            .unwrap()
            .unwrap();
        assert!(cased.matches("a Pass") && !cased.matches("a pass"));
    }

    #[test]
    fn globs_match_whole_values_and_step_over_characters() {
        for (pat, value, want) in [
            ("a*c", "abc", true),
            ("a*c", "abcd", false),
            ("a*c", "abcxc", true),
            ("a?c", "aéc", true),
            ("a?c", "ac", false),
            ("*a*b*", "xxaxxbxx", true),
            ("*a*b", "xxbxxa", false),
            ("a*b*c", "aXbXc", true),
            ("?", "", false),
            ("*?", "é", true),
        ] {
            assert_eq!(p(pat).matches(value), want, "{pat} on {value}");
        }
    }

    #[test]
    fn a_hostile_value_costs_no_more_than_pattern_times_value() {
        let value = "a".repeat(16 * 1024);
        let start = std::time::Instant::now();
        assert!(!p("*a*a*a*a*a*a*b").matches(&value));
        assert!(start.elapsed() < std::time::Duration::from_secs(1));
    }
}
