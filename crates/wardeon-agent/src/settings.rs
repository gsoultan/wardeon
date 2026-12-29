// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! A file with settings, one `NAME=value` a line, as systemd reads it too.

use std::io;

/// What the file is like before anybody has changed it.
#[cfg(windows)]
pub const EXAMPLE: &str = include_str!("../../../packaging/windows/agent.env");

fn bad(line: usize, why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("line {line} {why}"))
}

/// The text in `bytes`. PowerShell writes UTF-16 unless it is told not to,
/// and the Notepad of older systems puts a mark before UTF-8.
fn text(bytes: &[u8]) -> io::Result<String> {
    let units = |half: fn([u8; 2]) -> u16| {
        let (pairs, _) = bytes.as_chunks::<2>();
        let units: Vec<u16> = pairs.iter().skip(1).map(|p| half(*p)).collect();
        String::from_utf16(&units).ok()
    };
    let text = match bytes {
        [0xff, 0xfe, ..] => units(u16::from_le_bytes),
        [0xfe, 0xff, ..] => units(u16::from_be_bytes),
        [0xef, 0xbb, 0xbf, rest @ ..] => String::from_utf8(rest.to_vec()).ok(),
        _ => String::from_utf8(bytes.to_vec()).ok(),
    };
    text.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "it is not text in UTF-8"))
}

/// The name and the value in `line`, if it has any.
fn setting(line: &str) -> Option<Result<(&str, &str), &'static str>> {
    let line = line.trim();
    if line.is_empty() || line.starts_with(['#', ';']) {
        return None;
    }
    let Some((name, value)) = line.split_once('=') else {
        return Some(Err("is not NAME=value"));
    };
    let name = name.trim_end();
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return Some(Err("does not begin with the name of a setting"));
    }
    let value = value.trim();
    let quoted = ['"', '\'']
        .into_iter()
        .find_map(|q| value.strip_prefix(q)?.strip_suffix(q));
    Some(Ok((name, quoted.unwrap_or(value))))
}

/// The settings in a file. Of two with one name the last one counts.
///
/// # Errors
/// If a line is none. The line is named, not repeated: it may be a key.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn parse(file: &[u8]) -> io::Result<Vec<(String, String)>> {
    let mut all: Vec<(String, String)> = Vec::new();
    for (i, line) in text(file)?.lines().enumerate() {
        let Some(setting) = setting(line) else {
            continue;
        };
        let (name, value) = setting.map_err(|why| bad(i + 1, why))?;
        all.retain(|(n, _)| n != name);
        all.push((name.to_owned(), value.to_owned()));
    }
    Ok(all)
}

/// The file with the settings `given` in place of what it says of them.
/// Everything else in it stays.
///
/// # Errors
/// If it is no text.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn with(file: &[u8], given: &[(String, String)]) -> io::Result<String> {
    let mut out = String::new();
    for line in text(file)?.lines() {
        let of = setting(line).and_then(Result::ok);
        if !of.is_some_and(|(name, _)| given.iter().any(|(n, _)| n == name)) {
            out.push_str(line);
            out.push_str("\r\n");
        }
    }
    for (name, value) in given {
        out.push_str(&format!("{name}={value}\r\n"));
    }
    Ok(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn of(file: &[u8]) -> Vec<(String, String)> {
        parse(file).unwrap()
    }

    fn pairs(all: &[(&str, &str)]) -> Vec<(String, String)> {
        let own = |(n, v): &(&str, &str)| ((*n).to_owned(), (*v).to_owned());
        all.iter().map(own).collect()
    }

    #[test]
    fn a_file_is_read_as_people_write_it() {
        let file = "# The hub\r\nHUB = https://hub:7443 \r\n\r\n;no\r\nFILES=\"C:\\a b\\c.log\"\r\n\
                    KEY='x=y'\nEMPTY=\nHUB=second";
        let want = pairs(&[
            ("FILES", "C:\\a b\\c.log"),
            ("KEY", "x=y"),
            ("EMPTY", ""),
            ("HUB", "second"),
        ]);
        assert_eq!(of(file.as_bytes()), want);
        let mut utf8 = vec![0xef, 0xbb, 0xbf];
        utf8.extend(file.bytes());
        assert_eq!(of(&utf8), want);
        let mut utf16 = vec![0xff, 0xfe];
        utf16.extend(file.encode_utf16().flat_map(u16::to_le_bytes));
        assert_eq!(of(&utf16), want);
        assert!(of(b"").is_empty());
    }

    #[test]
    fn a_line_that_is_no_setting_is_named_and_not_repeated() {
        for wrong in [
            "A=1\nsecret",
            "A=1\n=secret",
            "A=1\nse cret=1",
            "A=1\n\"A=2\"",
        ] {
            let e = parse(wrong.as_bytes()).unwrap_err().to_string();
            assert!(e.starts_with("line 2 ") && !e.contains("cret"), "{e}");
        }
        assert!(parse(b"A=\xff").is_err());
    }

    #[test]
    fn what_is_given_takes_the_place_of_what_was_there() {
        let file = b"# Which hub\nHUB=a\n#KEY=\nNAME=web 1\n";
        let given = pairs(&[("KEY", "k"), ("HUB", "b")]);
        let new = with(file, &given).unwrap();
        assert_eq!(
            new,
            "# Which hub\r\n#KEY=\r\nNAME=web 1\r\nKEY=k\r\nHUB=b\r\n"
        );
        assert_eq!(with(new.as_bytes(), &[]).unwrap(), new);
    }
}
