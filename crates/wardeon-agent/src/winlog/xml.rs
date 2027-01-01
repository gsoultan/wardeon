// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! As much of XML as Windows writes its events in. It reads what is there and
//! makes nothing of it: no other files, no entities but the five and numbers,
//! nothing that grows.

/// One piece of a document.
#[derive(Debug, PartialEq, Eq)]
pub enum Piece<'a> {
    /// The start of an element, or all of one that is `closed` at once.
    Open {
        /// Without the part before a `:`.
        name: &'a str,
        attributes: &'a str,
        closed: bool,
    },
    Close,
    /// Still with `&amp;` and the like in it.
    Text(&'a str),
}

/// The pieces of what is left of a document. It ends where that is broken.
pub struct Xml<'a>(pub &'a str);

impl<'a> Iterator for Xml<'a> {
    type Item = Piece<'a>;

    fn next(&mut self) -> Option<Piece<'a>> {
        loop {
            let Some(tag) = self.0.strip_prefix('<') else {
                if self.0.is_empty() {
                    return None;
                }
                let (text, rest) = self.0.split_at(self.0.find('<').unwrap_or(self.0.len()));
                self.0 = rest;
                return Some(Piece::Text(text));
            };
            for (from, to) in [("!--", "-->"), ("![CDATA[", "]]>")] {
                if let Some(inside) = tag.strip_prefix(from) {
                    let (inside, rest) = inside.split_once(to)?;
                    self.0 = rest;
                    // Nobody reads a comment, but it is no part of the text.
                    let text = if from == "!--" { "" } else { inside };
                    return Some(Piece::Text(text));
                }
            }
            let end = end(tag)?;
            let (tag, rest) = (tag.get(..end)?, tag.get(end + 1..)?);
            self.0 = rest;
            if tag.starts_with(['?', '!']) {
                continue;
            }
            if tag.starts_with('/') {
                return Some(Piece::Close);
            }
            let (tag, closed) = match tag.strip_suffix('/') {
                Some(t) => (t, true),
                None => (tag, false),
            };
            let (name, attributes) = tag.split_once(char::is_whitespace).unwrap_or((tag, ""));
            return Some(Piece::Open {
                name: name.rsplit(':').next().unwrap_or_default(),
                attributes,
                closed,
            });
        }
    }
}

/// Where the `>` is that ends a tag. One in quotes does not.
fn end(tag: &str) -> Option<usize> {
    let mut quote = None;
    tag.bytes().position(|b| match (b, quote) {
        (b'"' | b'\'', None) => {
            quote = Some(b);
            false
        }
        (_, Some(q)) => {
            if b == q {
                quote = None;
            }
            false
        }
        _ => b == b'>',
    })
}

/// The value of the attribute `name`, still with `&amp;` and the like in it.
pub fn attribute<'a>(mut attributes: &'a str, name: &str) -> Option<&'a str> {
    loop {
        let (is, rest) = attributes.split_once('=')?;
        let rest = rest.trim_start();
        let quote = rest.chars().next().filter(|c| ['"', '\''].contains(c))?;
        let (value, rest) = rest.get(1..)?.split_once(quote)?;
        if is.trim() == name {
            return Some(value);
        }
        attributes = rest;
    }
}

/// Puts `text` in `out` as it was before it became XML.
pub fn unescape(mut text: &str, out: &mut String) {
    while let Some((before, after)) = text.split_once('&') {
        out.push_str(before);
        // `&#x10FFFF;` is the longest there is.
        let end = after.bytes().take(10).position(|b| b == b';');
        let known = end.and_then(|e| Some((character(after.get(..e)?)?, after.get(e + 1..)?)));
        match known {
            Some((c, rest)) => {
                out.push(c);
                text = rest;
            }
            None => {
                out.push('&');
                text = after;
            }
        }
    }
    out.push_str(text);
}

fn character(name: &str) -> Option<char> {
    match name {
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" => Some('\''),
        _ => {
            let number = name.strip_prefix('#')?;
            let number = match number.strip_prefix(['x', 'X']) {
                Some(hex) => u32::from_str_radix(hex, 16),
                None => number.parse(),
            };
            char::from_u32(number.ok()?)
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn a_document_comes_apart() {
        let open = |name, attributes, closed| Piece::Open {
            name,
            attributes,
            closed,
        };
        let text = "<?xml version='1.0'?><Event xmlns='a>b'><e:Data Name=\"x\">1 &gt; 0</e:Data><!-- > --><B/></Event><cut a='";
        let pieces: Vec<_> = Xml(text).collect();
        assert_eq!(
            pieces,
            [
                open("Event", "xmlns='a>b'", false),
                open("Data", "Name=\"x\"", false),
                Piece::Text("1 &gt; 0"),
                Piece::Close,
                Piece::Text(""),
                open("B", "", true),
                Piece::Close,
            ]
        );
    }

    #[test]
    fn attributes_are_found_by_their_whole_name() {
        let a = "Name='Service Control Manager' Guid='{1}' EventSourceName=\"it's\"";
        assert_eq!(attribute(a, "Name"), Some("Service Control Manager"));
        assert_eq!(attribute(a, "EventSourceName"), Some("it's"));
        assert_eq!(attribute(a, "SourceName"), None);
        for broken in ["Name", "Name=", "Name=x", "Name='x", ""] {
            assert_eq!(attribute(broken, "Name"), None, "{broken}");
        }
    }

    #[test]
    fn what_was_escaped_is_itself_again() {
        for (from, to) in [
            ("a &amp;&lt;b&gt; &quot;c&apos;", "a &<b> \"c'"),
            ("&#13;&#xA;&#x1F600;", "\r\n\u{1f600}"),
            // Once, not twice.
            ("&amp;lt;", "&lt;"),
            (
                "a & b && &nbsp; &#xD800; &#99999999999; &",
                "a & b && &nbsp; &#xD800; &#99999999999; &",
            ),
            ("&é;", "&é;"),
        ] {
            let mut out = String::new();
            unescape(from, &mut out);
            assert_eq!(out, to);
        }
    }
}
