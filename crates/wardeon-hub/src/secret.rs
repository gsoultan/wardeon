// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Secrets: how they are made, and what is kept of them.
//!
//! A session and an agent's key are 256 random bits, so a plain SHA-256 of
//! one tells nobody what it is and is cheap enough for every call. A
//! password is something a person chose, so it is stretched with
//! PBKDF2-HMAC-SHA256 first. Neither is ever stored as it is.

use std::io;
use std::num::NonZeroU32;

use aws_lc_rs::{digest, pbkdf2, rand};

/// The OWASP figure for PBKDF2-HMAC-SHA256: about 70 ms of one core. It is
/// stored with each password, so it can be raised without losing any.
const ROUNDS: NonZeroU32 = match NonZeroU32::new(600_000) {
    Some(n) => n,
    None => NonZeroU32::MIN,
};
/// The most rounds believed from the file: more would hang a sign-in.
const MAX_ROUNDS: u32 = 10_000_000;

/// The shortest password a person may choose: what NIST asks for where the
/// password is all there is.
pub const MIN_PASSWORD_CHARS: usize = 15;
/// The longest, in bytes.
pub const MAX_PASSWORD_BYTES: usize = 256;

/// What is kept of a session or a key.
pub type Digest = [u8; 32];

/// What is kept of `secret`, which must be random.
pub fn digest(secret: &str) -> Digest {
    let mut out = [0; 32];
    let d = digest::digest(&digest::SHA256, secret.as_bytes());
    for (to, from) in out.iter_mut().zip(d.as_ref()) {
        *to = *from;
    }
    out
}

/// `N` random bytes.
///
/// # Errors
/// If the system gives none.
pub fn random<const N: usize>() -> io::Result<[u8; N]> {
    let mut b = [0; N];
    rand::fill(&mut b).map_err(|_| io::Error::other("the system has no random numbers to give"))?;
    Ok(b)
}

/// A new secret of 256 random bits: `prefix`, then hexadecimal digits. The
/// prefix says what a string found in a file or a log is for.
///
/// # Errors
/// If the system gives no random numbers.
pub fn token(prefix: &str) -> io::Result<String> {
    Ok(format!("{prefix}{}", hex(&random::<32>()?)))
}

/// A new password to hand to a person: 125 random bits.
///
/// # Errors
/// If the system gives no random numbers.
pub fn new_password() -> io::Result<String> {
    words::<25>()
}

/// `N` letters and digits that nobody mistakes for one another, each of 5
/// random bits, with a dash after every fifth.
///
/// # Errors
/// If the system gives no random numbers.
pub fn words<const N: usize>() -> io::Result<String> {
    const LETTERS: &[u8; 32] = b"abcdefghjkmnpqrstuvwxyz023456789";
    let mut out = String::with_capacity(N + N / 5);
    for (i, b) in random::<N>()?.into_iter().enumerate() {
        if i > 0 && i % 5 == 0 {
            out.push('-');
        }
        out.push(char::from(
            LETTERS.get(usize::from(b % 32)).copied().unwrap_or(b'a'),
        ));
    }
    Ok(out)
}

/// What is kept of a password.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Password {
    rounds: NonZeroU32,
    salt: [u8; 16],
    hash: [u8; 32],
}

impl Password {
    /// What to keep of `text`. Takes about 70 ms of one core.
    ///
    /// # Errors
    /// If the system gives no random numbers.
    pub fn new(text: &str) -> io::Result<Password> {
        Password::with(text, ROUNDS)
    }

    pub(crate) fn with(text: &str, rounds: NonZeroU32) -> io::Result<Password> {
        let salt = random()?;
        let mut hash = [0; 32];
        pbkdf2::derive(
            pbkdf2::PBKDF2_HMAC_SHA256,
            rounds,
            &salt,
            text.as_bytes(),
            &mut hash,
        );
        Ok(Password { rounds, salt, hash })
    }

    /// One no text matches. Checking against it takes as long as against a
    /// real one, so how long a sign-in takes does not say whether the
    /// account exists.
    pub fn none() -> Password {
        Password {
            rounds: ROUNDS,
            salt: [0; 16],
            hash: [0; 32],
        }
    }

    /// Whether this was made from `text`. Takes about 70 ms of one core.
    pub fn is(&self, text: &str) -> bool {
        pbkdf2::verify(
            pbkdf2::PBKDF2_HMAC_SHA256,
            self.rounds,
            &self.salt,
            text.as_bytes(),
            &self.hash,
        )
        .is_ok()
    }

    /// Reads what [`Display`](std::fmt::Display) writes.
    pub fn parse(text: &str) -> Option<Password> {
        let mut parts = text.strip_prefix("pbkdf2-sha256:")?.split(':');
        let rounds = parts.next()?.parse().ok()?;
        let password = Password {
            rounds: NonZeroU32::new(rounds).filter(|n| n.get() <= MAX_ROUNDS)?,
            salt: unhex(parts.next()?)?,
            hash: unhex(parts.next()?)?,
        };
        parts.next().is_none().then_some(password)
    }
}

impl std::fmt::Display for Password {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "pbkdf2-sha256:{}:{}:{}",
            self.rounds,
            hex(&self.salt),
            hex(&self.hash)
        )
    }
}

/// `bytes` in base64, with the padding.
pub fn base64(bytes: &[u8]) -> String {
    let mut out = Vec::new();
    kinetio_http::codec::ws::base64_encode(&mut out, bytes);
    String::from_utf8(out).unwrap_or_default()
}

/// The bytes that `text` is the base64 of.
pub fn unbase64(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    kinetio_http::protobuf::json::decode_base64(text.as_bytes(), &mut out).then_some(out)
}

/// `bytes` in hexadecimal.
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// The bytes [`hex`] wrote.
pub fn unhex<const N: usize>(text: &str) -> Option<[u8; N]> {
    let (pairs, []) = text.as_bytes().as_chunks::<2>() else {
        return None;
    };
    let mut out = [0; N];
    if pairs.len() != N {
        return None;
    }
    let digit = |b: u8| char::from(b).to_digit(16);
    for (to, [high, low]) in out.iter_mut().zip(pairs) {
        *to = u8::try_from(digit(*high)? * 16 + digit(*low)?).ok()?;
    }
    Some(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn a_password_matches_itself_and_nothing_else() {
        let p = Password::with("correct horse battery", NonZeroU32::MIN).unwrap();
        assert!(p.is("correct horse battery"));
        for wrong in ["", "correct horse batter", "Correct horse battery"] {
            assert!(!p.is(wrong), "{wrong:?}");
        }
        // Two people with one password do not have the same thing stored.
        let again = Password::with("correct horse battery", NonZeroU32::MIN).unwrap();
        assert_ne!(p, again);
        assert!(!Password::none().is(""));
        // Or how long a sign-in takes would say which accounts there are.
        let real = Password::new("correct horse battery").unwrap();
        assert_eq!(Password::none().rounds, real.rounds);
    }

    #[test]
    fn a_stored_password_reads_back_and_a_damaged_one_does_not() {
        let p = Password::with("x", NonZeroU32::MIN).unwrap();
        let text = p.to_string();
        assert_eq!(Password::parse(&text), Some(p));
        for bad in [
            "",
            "pbkdf2-sha256:",
            "pbkdf2-sha256:0:00:00",
            text.trim_end_matches(|c: char| c != ':'),
            &format!("{text}:"),
            &format!("{text}0"),
            &text.replacen(":1:", ":10000001:", 1),
            &text.replacen("sha256", "sha512", 1),
        ] {
            assert_eq!(Password::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn secrets_are_long_and_never_the_same() {
        let (a, b) = (token("wardeon_").unwrap(), token("wardeon_").unwrap());
        assert_eq!(a.len(), 8 + 64);
        assert_ne!(a, b);
        assert_ne!(digest(&a), digest(&b));
        let p = new_password().unwrap();
        assert_eq!(p.len(), 29);
        assert!(p.chars().count() >= MIN_PASSWORD_CHARS);
        assert_ne!(p, new_password().unwrap());
        assert_eq!(unhex::<32>(&hex(&digest(&a))), Some(digest(&a)));
    }

    #[test]
    fn the_digest_is_sha_256() {
        assert_eq!(
            hex(&digest("abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
