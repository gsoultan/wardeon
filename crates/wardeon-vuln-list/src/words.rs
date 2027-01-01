// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What a vulnerability is, in a sentence.

/// The most bytes of it.
const MAX: usize = 240;
/// A sentence shorter than this says little without the next.
const SHORT: usize = 80;
/// What every vulnerability of Linux begins with.
const LINUX: &str = "In the Linux kernel, the following vulnerability has been resolved:";

/// The beginning of `text`, which may go on for pages.
pub fn sentence(text: &str) -> String {
    let text = text.trim_start();
    let (before, text) = match text.strip_prefix(LINUX) {
        Some(rest) => ("Linux: ", rest.trim_start()),
        None => ("", text),
    };
    // What follows an empty line goes into how it was found.
    let first = text.split("\n\n").next().unwrap_or_default();
    let mut all = before.to_owned();
    for word in first.split_whitespace() {
        let ended = all.len() >= SHORT && all.ends_with(['.', '!', '?']);
        if ended && word.starts_with(|c: char| c.is_uppercase() || !c.is_alphanumeric()) {
            break;
        }
        if all.len() + 1 + word.len() > MAX - "\u{2026}".len() {
            all.push('\u{2026}');
            break;
        }
        if !all.is_empty() && !all.ends_with(' ') {
            all.push(' ');
        }
        // A word of its own may hold what would end a line in a terminal.
        all.extend(word.chars().filter(|c| !c.is_control()));
    }
    all.trim_end().to_owned()
}

/// What an advisory says of each vulnerability, as Red Hat writes it,
/// `* bash: what it is (CVE-2024-1234)`, and SUSE,
/// `- CVE-2024-1234: what it is (bsc#123)`.
pub fn lines(text: &str) -> impl Iterator<Item = (&str, &str)> {
    text.lines().filter_map(|line| {
        let line = line.trim().strip_prefix(['*', '-'])?.trim();
        if line.starts_with("CVE-") {
            let (name, what) = line.split_once(':')?;
            let what = what.trim();
            let what = what.split(" (bsc#").next().unwrap_or(what);
            return Some((name, what));
        }
        let (what, name) = line.strip_suffix(')')?.rsplit_once(" (")?;
        name.starts_with("CVE-").then_some((name, what))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_is_as_long_as_it_has_to_be() {
        for (text, want) in [
            ("", ""),
            ("Short.", "Short."),
            (
                "A flaw in version 5.6.0. \r It is in what is built, and not in what it is \
                 built from, where anybody could see it. More follows.",
                "A flaw in version 5.6.0. It is in what is built, and not in what it is \
                 built from, where anybody could see it.",
            ),
            (
                "In the Linux kernel, the following vulnerability has been resolved:\n\n\
                 net: fix a thing\n\nIt was broken.",
                "Linux: net: fix a thing",
            ),
        ] {
            assert_eq!(sentence(text), want);
        }
        let long = sentence(&"gr\u{f6}\u{df}e ".repeat(100));
        assert!(long.len() <= MAX && long.ends_with("e\u{2026}"), "{long}");
        // One word that is longer than all may be.
        assert_eq!(sentence(&"x".repeat(1000)), "\u{2026}");
    }

    #[test]
    fn each_line_of_an_advisory_is_of_one() {
        let text = "Security Fix(es):\n\n\
                    * kernel: a thing (with a bracket) (CVE-2025-22058)\n  \
                    * kernel: another (CVE-2025-37823)\n\
                    - CVE-2024-39371: io_uring: check a pointer (bsc#1226990).\n\
                    - CVE-2024-1: no more\n\
                    - Fix it (bsc#1)\n\
                    * (CVE-2025-1)\n";
        assert_eq!(
            lines(text).collect::<Vec<_>>(),
            [
                ("CVE-2025-22058", "kernel: a thing (with a bracket)"),
                ("CVE-2025-37823", "kernel: another"),
                ("CVE-2024-39371", "io_uring: check a pointer"),
                ("CVE-2024-1", "no more"),
            ]
        );
    }
}
