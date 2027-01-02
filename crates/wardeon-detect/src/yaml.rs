// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The part of YAML that Sigma rules are written in.
//!
//! Block and flow mappings and sequences, plain, single- and double-quoted
//! scalars, literal (`|`) and folded (`>`) blocks, comments and several
//! documents in one file. Anchors, aliases, tags and merge keys are refused:
//! no Sigma rule needs them, and an alias is how a small YAML file becomes a
//! large tree. What is not understood is an error naming its line, never a
//! guess, because a rule read wrongly is a rule that silently misses.

use std::fmt;
use std::ops::Range;

/// The deepest nesting a document may have.
const MAX_DEPTH: u32 = 16;
/// The most values one file may hold.
const MAX_NODES: u32 = 50_000;

/// A value and the line it starts on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Node {
    /// The line in the file, from 1.
    pub line: u32,
    /// The value.
    pub kind: Kind,
}

/// What a [`Node`] holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Nothing: an empty value, `~` or `null`.
    Null,
    /// Text, a number or a boolean, as written.
    Scalar(String),
    /// A list.
    Seq(Vec<Node>),
    /// Named values, in order. No name appears twice.
    Map(Vec<(String, Node)>),
}

impl Node {
    /// The value under `key`, if this is a mapping that has it.
    pub fn get(&self, key: &str) -> Option<&Node> {
        match &self.kind {
            Kind::Map(m) => m.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    /// The text, if this is a scalar.
    pub fn text(&self) -> Option<&str> {
        match &self.kind {
            Kind::Scalar(s) => Some(s),
            _ => None,
        }
    }
}

/// Why a file is not YAML this parser reads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    /// The line, from 1.
    pub line: u32,
    /// What is wrong, worded for whoever wrote the file.
    pub what: String,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}: {}", self.line, self.what)
    }
}

impl std::error::Error for Error {}

type Res<T> = Result<T, Error>;

fn err<T>(line: u32, what: impl Into<String>) -> Res<T> {
    Err(Error {
        line,
        what: what.into(),
    })
}

/// Reads every document in `text`.
///
/// # Errors
/// If the text uses YAML this parser does not read, or is malformed.
pub fn parse(text: &str) -> Res<Vec<Node>> {
    Ok(parse_at(text)?.into_iter().map(|(n, _)| n).collect())
}

/// The same, each with where it is in `text`, comments before it included.
pub fn parse_at(text: &str) -> Res<Vec<(Node, Range<usize>)>> {
    let mut docs = Vec::new();
    let mut lines: Vec<Line<'_>> = Vec::new();
    let mut nodes = 0;
    let whole = text;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut at = whole.len() - text.len();
    let mut from = at;
    for (no, line) in (1u32..).zip(text.split_inclusive('\n')) {
        let raw = line.strip_suffix('\n').unwrap_or(line);
        let raw = raw.strip_suffix('\r').unwrap_or(raw);
        let begins = at;
        at += line.len();
        if raw == "---" || raw == "..." || raw.starts_with("--- ") {
            if let Some(node) = finish(&mut lines, &mut nodes)? {
                docs.push((node, from..begins));
            }
            from = at;
            if let Some(rest) = raw.strip_prefix("--- ")
                && !rest.trim_start().is_empty()
                && !rest.trim_start().starts_with('#')
            {
                return err(no, "put the document on the line after `---`");
            }
            continue;
        }
        let body = raw.trim_start_matches(' ');
        lines.push(Line {
            no,
            indent: raw.len() - body.len(),
            text: body.trim_end(),
            raw,
        });
    }
    if let Some(node) = finish(&mut lines, &mut nodes)? {
        docs.push((node, from..at));
    }
    Ok(docs)
}

/// Parses the lines gathered for one document, if they hold anything.
fn finish(lines: &mut Vec<Line<'_>>, nodes: &mut u32) -> Res<Option<Node>> {
    let mut p = Parser {
        lines: std::mem::take(lines),
        at: 0,
        nodes: *nodes,
    };
    let Some(first) = p.peek()? else {
        *nodes = p.nodes;
        return Ok(None);
    };
    let node = p.node(first.indent, 0)?;
    if let Some(extra) = p.peek()? {
        return err(extra.no, "this line does not belong to the value above it");
    }
    *nodes = p.nodes;
    Ok(Some(node))
}

#[derive(Clone, Copy)]
struct Line<'a> {
    no: u32,
    indent: usize,
    /// Without indentation and trailing spaces.
    text: &'a str,
    raw: &'a str,
}

struct Parser<'a> {
    lines: Vec<Line<'a>>,
    at: usize,
    nodes: u32,
}

impl<'a> Parser<'a> {
    /// The next line that is not blank or a comment.
    fn peek(&mut self) -> Res<Option<Line<'a>>> {
        while let Some(&l) = self.lines.get(self.at) {
            if l.text.is_empty() || l.text.starts_with('#') {
                self.at += 1;
                continue;
            }
            if l.text.starts_with('\t') {
                return err(l.no, "indent with spaces, not tabs");
            }
            return Ok(Some(l));
        }
        Ok(None)
    }

    fn make(&mut self, line: u32, kind: Kind) -> Res<Node> {
        self.nodes += 1;
        if self.nodes > MAX_NODES {
            return err(line, format!("the file holds more than {MAX_NODES} values"));
        }
        Ok(Node { line, kind })
    }

    /// The value starting on the next line, which is indented by `indent`.
    fn node(&mut self, indent: usize, depth: u32) -> Res<Node> {
        let Some(l) = self.peek()? else {
            return err(0, "expected a value");
        };
        if depth > MAX_DEPTH {
            return err(l.no, format!("nested more than {MAX_DEPTH} levels deep"));
        }
        if is_item(l.text) {
            self.seq(indent, depth)
        } else if split_key(l)?.is_some() {
            self.map(indent, depth)
        } else {
            self.at += 1;
            self.inline(l, l.text, indent.saturating_sub(1), depth)
        }
    }

    fn seq(&mut self, indent: usize, depth: u32) -> Res<Node> {
        let mut items = Vec::new();
        let mut first = 0;
        while let Some(l) = self.peek()? {
            if l.indent != indent || !is_item(l.text) {
                if l.indent > indent {
                    return err(l.no, "indented more than the list it follows");
                }
                break;
            }
            if first == 0 {
                first = l.no;
            }
            let rest = l.text.get(1..).unwrap_or("");
            let value = rest.trim_start_matches(' ');
            if value.is_empty() || value.starts_with('#') {
                self.at += 1;
                items.push(self.below(l, indent, depth)?);
                continue;
            }
            // The rest of the line is a value of its own, indented to where
            // it starts, so `- a: 1` and `- - x` read like their long forms.
            let inner = Line {
                indent: indent + (l.text.len() - value.len()),
                text: value,
                ..l
            };
            if is_item(value) || split_key(inner)?.is_some() {
                if let Some(slot) = self.lines.get_mut(self.at) {
                    *slot = inner;
                }
                items.push(self.node(inner.indent, depth + 1)?);
            } else {
                self.at += 1;
                items.push(self.inline(inner, value, indent, depth + 1)?);
            }
        }
        self.make(first, Kind::Seq(items))
    }

    fn map(&mut self, indent: usize, depth: u32) -> Res<Node> {
        let mut entries: Vec<(String, Node)> = Vec::new();
        let mut first = 0;
        while let Some(l) = self.peek()? {
            if l.indent != indent {
                if l.indent > indent {
                    return err(l.no, "indented more than the entry it follows");
                }
                break;
            }
            let Some((key, value)) = split_key(l)? else {
                return err(l.no, "expected `name: value`");
            };
            if first == 0 {
                first = l.no;
            }
            if entries.iter().any(|(k, _)| *k == key) {
                return err(l.no, format!("`{key}` is given twice"));
            }
            self.at += 1;
            let node = if value.is_empty() || value.starts_with('#') {
                self.below(l, indent, depth)?
            } else {
                self.inline(l, value, indent, depth + 1)?
            };
            entries.push((key, node));
        }
        self.make(first, Kind::Map(entries))
    }

    /// The value on the lines below `l`, or null if there is none. A list
    /// may sit at its key's own indentation.
    fn below(&mut self, l: Line<'a>, indent: usize, depth: u32) -> Res<Node> {
        match self.peek()? {
            Some(n) if n.indent > indent => self.node(n.indent, depth + 1),
            Some(n) if n.indent == indent && is_item(n.text) && !is_item(l.text) => {
                self.node(n.indent, depth + 1)
            }
            _ => self.make(l.no, Kind::Null),
        }
    }

    /// A value that starts on `l` with `text`; the lines that continue it
    /// are indented more than `indent`.
    fn inline(&mut self, l: Line<'a>, text: &str, indent: usize, depth: u32) -> Res<Node> {
        match text.as_bytes().first() {
            Some(b'|' | b'>') => self.block(l, text, indent),
            Some(b'[' | b'{') => {
                let whole = self.gather(l, text, indent)?;
                let mut c = Cursor {
                    text: &whole,
                    at: 0,
                    line: l.no,
                };
                let node = self.flow(&mut c, depth)?;
                c.end()?;
                Ok(node)
            }
            Some(b'"' | b'\'') => {
                let whole = self.gather(l, text, indent)?;
                let mut c = Cursor {
                    text: &whole,
                    at: 0,
                    line: l.no,
                };
                let s = c.quoted()?;
                c.end()?;
                self.make(l.no, Kind::Scalar(s))
            }
            _ => {
                let mut out = plain_start(l.no, strip_comment(text))?.to_owned();
                while let Some(n) = self.peek()? {
                    if n.indent <= indent {
                        break;
                    }
                    if split_key(n)?.is_some() {
                        return err(n.no, "a value and nested names cannot follow one name");
                    }
                    out.push(' ');
                    out.push_str(strip_comment(n.text));
                    self.at += 1;
                }
                let kind = match out.as_str() {
                    "~" | "null" | "Null" | "NULL" => Kind::Null,
                    _ => Kind::Scalar(out),
                };
                self.make(l.no, kind)
            }
        }
    }

    /// `text` and as many following lines as its brackets or quotes need.
    fn gather(&mut self, l: Line<'a>, text: &str, indent: usize) -> Res<String> {
        let mut whole = text.to_owned();
        while !balanced(&whole) {
            let Some(&n) = self.lines.get(self.at) else {
                return err(l.no, "a quote or bracket opened here is never closed");
            };
            if n.indent <= indent && !n.text.is_empty() && !n.text.starts_with([']', '}']) {
                return err(l.no, "a quote or bracket opened here is never closed");
            }
            self.at += 1;
            whole.push(' ');
            whole.push_str(n.text);
        }
        Ok(whole)
    }

    /// A literal (`|`) or folded (`>`) block.
    fn block(&mut self, l: Line<'a>, header: &str, indent: usize) -> Res<Node> {
        let folded = header.starts_with('>');
        let (mut keep, mut strip) = (false, false);
        for c in strip_comment(header.get(1..).unwrap_or("")).chars() {
            match c {
                '+' => keep = true,
                '-' => strip = true,
                _ => return err(l.no, "only `+` or `-` may follow `|` or `>`"),
            }
        }
        let mut out = String::new();
        let mut own: Option<usize> = None;
        let mut fold = false;
        while let Some(&n) = self.lines.get(self.at) {
            if n.text.is_empty() {
                self.at += 1;
                out.push('\n');
                fold = false;
                continue;
            }
            if n.indent <= indent {
                break;
            }
            let own = *own.get_or_insert(n.indent);
            if n.indent < own {
                return err(n.no, "indented less than the block it is in");
            }
            self.at += 1;
            if folded && fold {
                // The line break before this line folds to a space.
                out.pop();
                out.push(' ');
            }
            out.push_str(n.raw.get(own..).unwrap_or("").trim_end());
            out.push('\n');
            fold = true;
        }
        if !keep {
            let end = out.trim_end_matches('\n').len();
            let had = out.len() > end;
            out.truncate(end);
            if had && !strip && !out.is_empty() {
                out.push('\n');
            }
        }
        self.make(l.no, Kind::Scalar(out))
    }

    fn flow(&mut self, c: &mut Cursor<'_>, depth: u32) -> Res<Node> {
        if depth > MAX_DEPTH {
            return err(c.line, format!("nested more than {MAX_DEPTH} levels deep"));
        }
        c.space();
        match c.peek() {
            Some(b'[') => {
                c.at += 1;
                let mut items = Vec::new();
                loop {
                    c.space();
                    if c.take(b']') {
                        return self.make(c.line, Kind::Seq(items));
                    }
                    items.push(self.flow(c, depth + 1)?);
                    c.space();
                    if !c.take(b',') && c.peek() != Some(b']') {
                        return err(c.line, "expected `,` or `]` in this list");
                    }
                }
            }
            Some(b'{') => {
                c.at += 1;
                let mut entries: Vec<(String, Node)> = Vec::new();
                loop {
                    c.space();
                    if c.take(b'}') {
                        return self.make(c.line, Kind::Map(entries));
                    }
                    let key = match c.peek() {
                        Some(b'"' | b'\'') => c.quoted()?,
                        _ => c.plain(true)?,
                    };
                    if entries.iter().any(|(k, _)| *k == key) {
                        return err(c.line, format!("`{key}` is given twice"));
                    }
                    c.space();
                    let value = if c.take(b':') {
                        self.flow(c, depth + 1)?
                    } else {
                        self.make(c.line, Kind::Null)?
                    };
                    entries.push((key, value));
                    c.space();
                    if !c.take(b',') && c.peek() != Some(b'}') {
                        return err(c.line, "expected `,` or `}` in this mapping");
                    }
                }
            }
            Some(b'"' | b'\'') => {
                let s = c.quoted()?;
                self.make(c.line, Kind::Scalar(s))
            }
            Some(b',' | b'}' | b']') => self.make(c.line, Kind::Null),
            Some(_) => {
                let s = c.plain(false)?;
                let kind = match s.as_str() {
                    "~" | "null" => Kind::Null,
                    _ => Kind::Scalar(s),
                };
                self.make(c.line, kind)
            }
            None => err(c.line, "expected a value"),
        }
    }
}

/// Whether a line is a list item.
fn is_item(text: &str) -> bool {
    text == "-" || text.starts_with("- ")
}

/// Splits `name: value` into its name and value, or returns `None` if the
/// line is not one.
fn split_key(l: Line<'_>) -> Res<Option<(String, &str)>> {
    let text = l.text;
    if let Some(b'"' | b'\'') = text.as_bytes().first() {
        let mut c = Cursor {
            text,
            at: 0,
            line: l.no,
        };
        let Ok(key) = c.quoted() else {
            return Ok(None);
        };
        c.space();
        let rest = text.get(c.at..).unwrap_or("");
        return Ok(match rest.strip_prefix(':') {
            Some(v) if v.is_empty() || v.starts_with(' ') => Some((key, v.trim_start())),
            _ => None,
        });
    }
    if text.starts_with(['[', '{', '#', '|', '>']) {
        return Ok(None);
    }
    let text = strip_comment(text);
    let mut from = 0;
    while let Some(i) = text.get(from..).and_then(|t| t.find(':')) {
        let at = from + i;
        let after = text.get(at + 1..).unwrap_or("");
        if after.is_empty() || after.starts_with(' ') {
            let key = text.get(..at).unwrap_or("").trim_end();
            if key.is_empty() {
                return err(l.no, "a name is missing before `:`");
            }
            plain_start(l.no, key)?;
            // The value keeps its comment here; whoever reads it strips it,
            // since a quoted value may hold a `#`.
            let value = l.text.get(at + 1..).unwrap_or("").trim_start();
            return Ok(Some((key.to_owned(), value)));
        }
        from = at + 1;
    }
    Ok(None)
}

/// Refuses a plain scalar that starts with a character YAML reserves.
fn plain_start(line: u32, s: &str) -> Res<&str> {
    match s.as_bytes().first() {
        Some(b'*') => err(line, "quote a value that starts with `*`"),
        Some(b'&') => err(line, "anchors (`&`) are not supported; quote the value"),
        Some(b'!') => err(line, "tags (`!`) are not supported; quote the value"),
        Some(b'%' | b'@' | b'`') => err(line, "quote a value that starts with this character"),
        _ => Ok(s),
    }
}

/// `s` without a trailing ` # comment` and the spaces before it.
fn strip_comment(s: &str) -> &str {
    if s.starts_with('#') {
        return "";
    }
    match s.find(" #") {
        Some(i) => s.get(..i).unwrap_or("").trim_end(),
        None => s.trim_end(),
    }
}

/// Whether every quote and bracket in `s` is closed.
fn balanced(s: &str) -> bool {
    let mut depth = 0i32;
    let mut quote = None;
    let mut bytes = s.bytes();
    let opener = s.as_bytes().first().copied();
    while let Some(b) = bytes.next() {
        match quote {
            Some(b'"') if b == b'\\' => {
                bytes.next();
            }
            Some(q) => {
                if b == q {
                    quote = None;
                    if depth == 0 && matches!(opener, Some(b'"' | b'\'')) {
                        // `''` inside single quotes is one quote, and starts
                        // a string again, so the state stays right.
                        continue;
                    }
                }
            }
            None => match b {
                b'"' | b'\'' => quote = Some(b),
                b'[' | b'{' => depth += 1,
                b']' | b'}' => depth -= 1,
                _ => {}
            },
        }
    }
    quote.is_none() && (depth <= 0 || !matches!(opener, Some(b'[' | b'{')))
}

struct Cursor<'a> {
    text: &'a str,
    at: usize,
    line: u32,
}

impl Cursor<'_> {
    fn peek(&self) -> Option<u8> {
        self.text.as_bytes().get(self.at).copied()
    }

    fn take(&mut self, b: u8) -> bool {
        let hit = self.peek() == Some(b);
        if hit {
            self.at += 1;
        }
        hit
    }

    fn space(&mut self) {
        while self.peek() == Some(b' ') {
            self.at += 1;
        }
    }

    /// Checks that only a comment follows.
    fn end(&mut self) -> Res<()> {
        self.space();
        match self.peek() {
            None | Some(b'#') => Ok(()),
            Some(_) => err(self.line, "unexpected text after the value"),
        }
    }

    /// A plain scalar inside `[]` or `{}`.
    fn plain(&mut self, key: bool) -> Res<String> {
        let start = self.at;
        while let Some(b) = self.peek() {
            let next = self.text.as_bytes().get(self.at + 1);
            let ends = matches!(b, b',' | b']' | b'}' | b'[' | b'{')
                || (b == b':' && (key || matches!(next, None | Some(b' '))));
            if ends {
                break;
            }
            self.at += 1;
        }
        let s = self.text.get(start..self.at).unwrap_or("").trim_end();
        if s.is_empty() {
            return err(self.line, "expected a value");
        }
        Ok(plain_start(self.line, s)?.to_owned())
    }

    /// A quoted scalar.
    fn quoted(&mut self) -> Res<String> {
        let open = self.peek();
        self.at += 1;
        let mut out = String::new();
        let mut run = self.at;
        while let Some(b) = self.peek() {
            if Some(b) == open {
                out.push_str(self.text.get(run..self.at).unwrap_or(""));
                self.at += 1;
                if open == Some(b'\'') && self.peek() == Some(b'\'') {
                    out.push('\'');
                    self.at += 1;
                    run = self.at;
                    continue;
                }
                return Ok(out);
            }
            if b == b'\\' && open == Some(b'"') {
                out.push_str(self.text.get(run..self.at).unwrap_or(""));
                self.at += 1;
                self.escape(&mut out)?;
                run = self.at;
                continue;
            }
            self.at += 1;
        }
        err(self.line, "a quote opened here is never closed")
    }

    fn escape(&mut self, out: &mut String) -> Res<()> {
        let Some(b) = self.peek() else {
            return err(self.line, "a `\\` ends the text");
        };
        self.at += 1;
        let digits = match b {
            b'n' => {
                out.push('\n');
                return Ok(());
            }
            b't' => {
                out.push('\t');
                return Ok(());
            }
            b'r' => {
                out.push('\r');
                return Ok(());
            }
            b'0' => {
                out.push('\0');
                return Ok(());
            }
            b'"' | b'\\' | b'/' | b' ' => {
                out.push(char::from(b));
                return Ok(());
            }
            b'x' => 2,
            b'u' => 4,
            b'U' => 8,
            _ => {
                return err(
                    self.line,
                    "unknown escape in double quotes; use single quotes for text with `\\`",
                );
            }
        };
        let hex = self.text.get(self.at..self.at + digits).unwrap_or("");
        let c = u32::from_str_radix(hex, 16).ok().and_then(char::from_u32);
        let Some(c) = c else {
            return err(self.line, "malformed `\\x`, `\\u` or `\\U` escape");
        };
        out.push(c);
        self.at += digits;
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    fn one(text: &str) -> Node {
        let mut docs = parse(text).unwrap_or_else(|e| panic!("{e}\n{text}"));
        assert_eq!(docs.len(), 1, "{text}");
        docs.remove(0)
    }

    fn show(n: &Node) -> String {
        match &n.kind {
            Kind::Null => "null".into(),
            Kind::Scalar(s) => format!("{s:?}"),
            Kind::Seq(v) => format!("[{}]", v.iter().map(show).collect::<Vec<_>>().join(", ")),
            Kind::Map(m) => format!(
                "{{{}}}",
                m.iter()
                    .map(|(k, v)| format!("{k}: {}", show(v)))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        }
    }

    fn is(text: &str, want: &str) {
        assert_eq!(show(&one(text)), want, "{text}");
    }

    #[test]
    fn block_maps_and_lists() {
        is(
            "a: 1\nb:\n  c: x y\n  d:\n    - 1\n    - 'two'\ne:\n- p\n- q\nf:\n",
            r#"{a: "1", b: {c: "x y", d: ["1", "two"]}, e: ["p", "q"], f: null}"#,
        );
        is(
            "- a: 1\n  b: 2\n- c: 3\n-\n  d: 4\n- - x\n  - y\n",
            r#"[{a: "1", b: "2"}, {c: "3"}, {d: "4"}, ["x", "y"]]"#,
        );
    }

    #[test]
    fn scalars_keep_what_was_written() {
        is(
            r#"a: 'it''s \n * ? #x'
b: "tab\t\"q\" \u00e9" # note
c: http://x/y:80 z # note
d: C:\Windows\*
e: ~
f: "~"
'g h': '*'
i|contains|all: x
"#,
            concat!(
                r#"{a: "it's \\n * ? #x", b: "tab\t\"q\" é", c: "http://x/y:80 z", "#,
                r#"d: "C:\\Windows\\*", e: null, f: "~", g h: "*", i|contains|all: "x"}"#
            ),
        );
    }

    #[test]
    fn blocks_and_flow() {
        is(
            "a: |\n  one\n    two\n\n  three\nb: >-\n  p\n  q\n\n  r\nc: [x, 'y, z', {k: v, n: [1]}]\nd: [\n  a,\n  b\n]\n",
            r#"{a: "one\n  two\n\nthree\n", b: "p q\n\nr", c: ["x", "y, z", {k: "v", n: ["1"]}], d: ["a", "b"]}"#,
        );
        is("a: x\n  y\n  z\nb: 1", r#"{a: "x y z", b: "1"}"#);
    }

    #[test]
    fn documents_are_split() {
        let docs = parse("# head\n---\na: 1\n---\nb: 2\n...\n").unwrap();
        assert_eq!(docs.len(), 2);
        assert_eq!(docs.first().map(|d| d.line), Some(3));
    }

    #[test]
    fn what_is_not_understood_is_refused_with_its_line() {
        for (text, line) in [
            ("a: *x", 1),
            ("a: &x 1", 1),
            ("a: !!int 1", 1),
            ("a: 1\na: 2", 2),
            ("a: 1\n  b: 2", 2),
            ("a:\n\t- 1", 2),
            ("a: [1, 2", 1),
            ("a: 'x", 1),
            ("a: \"\\q\"", 1),
            ("a: 'x' y", 1),
            ("a:\n  - 1\n b: 2", 3),
        ] {
            let e = parse(text).unwrap_err();
            assert_eq!(e.line, line, "{text:?}: {e}");
        }
        let deep = format!("a: {}{}", "[".repeat(40), "]".repeat(40));
        assert!(parse(&deep).unwrap_err().what.contains("deep"));
    }

    #[test]
    fn broken_input_is_an_error_never_a_panic_or_a_hang() {
        let seed = "title: x\ndetection:\n  sel:\n    - A|b: 'c''d'\n      e: [1, {a: \"\\u00e9\"}]\n  k: |\n    p\n    q\n  condition: sel and not k # c\n---\nb: >+\n  x\n";
        let mut rng = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = |n: usize| {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            (rng % n as u64) as usize
        };
        let alphabet = b" \n\t:-#'\"[]{}|>\\,*&!ab\xc3\xa9";
        for _ in 0..60_000 {
            let mut b = seed.as_bytes().to_vec();
            for _ in 0..=next(6) {
                let i = next(b.len());
                let c = alphabet.get(next(alphabet.len())).copied().unwrap_or(b' ');
                match next(3) {
                    0 => b.insert(i, c),
                    1 => {
                        b.remove(i);
                    }
                    _ => {
                        if let Some(x) = b.get_mut(i) {
                            *x = c;
                        }
                    }
                }
            }
            let _ = parse(&String::from_utf8_lossy(&b));
        }
    }
}
