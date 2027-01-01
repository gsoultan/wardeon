// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What a program was started with, without the passwords in it.

/// The most of a program and its arguments.
const MAX_COMMAND: usize = 1024;

/// Stands for what is left out.
const HIDDEN: &[u8] = b"***";

/// Whether what follows `name` in a command is not for others to see.
fn secret(name: &[u8]) -> bool {
    const ENDS: &[&[u8]] = &[
        b"access-key",
        b"access_key",
        b"api-key",
        b"api_key",
        b"apikey",
        b"passphrase",
        b"passwd",
        b"password",
        b"secret",
        b"secret-key",
        b"secret_key",
        b"secretkey",
        b"token",
    ];
    // These end other words too, such as `--bypass`.
    const WORDS: &[&[u8]] = &[b"pass", b"pwd"];
    let before = |end: &[u8]| {
        let (before, last) = name.split_at_checked(name.len().checked_sub(end.len())?)?;
        last.eq_ignore_ascii_case(end).then_some(before)
    };
    let word = |w: &&[u8]| {
        let before = before(w)?;
        (!before.last().is_some_and(u8::is_ascii_alphabetic)).then_some(())
    };
    ENDS.iter().any(|e| before(e).is_some()) || WORDS.iter().any(|w| word(w).is_some())
}

/// Writes a program with its arguments as one line. What looks like a password
/// or a key is left out: whoever may look at the inventory need not know those
/// of every host. An option begins with one of `signs`.
pub fn line<'a>(arguments: impl Iterator<Item = &'a [u8]>, signs: &[u8], to: &mut Vec<u8>) {
    let option = |a: &[u8]| a.first().is_some_and(|b| signs.contains(b));
    let mut hide = false;
    for (i, a) in arguments.enumerate() {
        if to.len() >= MAX_COMMAND {
            break;
        }
        if i > 0 {
            to.push(b' ');
        }
        if std::mem::take(&mut hide) && !option(a) {
            to.extend_from_slice(HIDDEN);
            continue;
        }
        let at = a.iter().position(|b| matches!(b, b'=' | b':'));
        let (name, value) = a.split_at(at.unwrap_or(a.len()));
        if !value.is_empty() && secret(name) {
            to.extend_from_slice(name);
            to.extend(value.first());
            to.extend_from_slice(HIDDEN);
            continue;
        }
        hide = value.is_empty() && option(a) && secret(name);
        without_user(a, to);
    }
    // A program may write what it likes there, and some fill it with spaces.
    to.truncate(MAX_COMMAND);
    to.truncate(to.trim_ascii_end().len());
}

/// Writes `text` without the password in `https://user:password@host`.
fn without_user(text: &[u8], to: &mut Vec<u8>) {
    let scheme = text.windows(3).position(|w| w == b"://").map(|i| i + 3);
    let (start, rest) = text.split_at(scheme.unwrap_or(0));
    let host = rest
        .split(|b| matches!(b, b'/' | b'?' | b'#'))
        .next()
        .unwrap_or_default();
    let at = host.iter().rposition(|b| *b == b'@');
    let user = at.and_then(|at| host.get(..at)).unwrap_or_default();
    if scheme.is_none() || !user.contains(&b':') {
        to.extend_from_slice(text);
        return;
    }
    to.extend_from_slice(start);
    let name = user.split(|b| *b == b':').next().unwrap_or_default();
    to.extend_from_slice(name);
    to.push(b':');
    to.extend_from_slice(HIDDEN);
    to.extend_from_slice(rest.get(user.len()..).unwrap_or_default());
}
