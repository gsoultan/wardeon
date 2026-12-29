// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The second factor: a code that an app on a phone shows for 30 seconds
//! (TOTP, RFC 6238), or a recovery code for somebody who lost the phone.
//!
//! The app and the hub make the code from a secret both have. It cannot be
//! kept as a hash, as everything else here is, because the hub needs it to
//! make the code. It is of no use without the password.

use std::io;

use aws_lc_rs::{constant_time, hmac};

use crate::secret::{Digest, digest, hex, random, unhex, words};

/// How many recovery codes an account is given.
pub const RECOVERY_CODES: usize = 10;
/// The longest code that is looked at: one with a space after each letter.
pub const MAX_CODE_BYTES: usize = 64;
/// How long a code is shown, in seconds.
const STEP: i64 = 30;
/// The digits of a code, and one more than the highest.
const DIGITS: usize = 6;
const MODULUS: u32 = 1_000_000;

/// What the app and the hub have in common: 160 bits, as RFC 4226 asks for.
pub type Secret = [u8; 20];

/// What is kept of an account's second factor.
#[derive(Clone, PartialEq, Eq)]
pub struct Factor {
    pub secret: Secret,
    /// The digests of the recovery codes that are left.
    pub recovery: Vec<Digest>,
}

/// A code that is right.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Right {
    /// One of the app's, for this step of 30 seconds.
    App(i64),
    /// A recovery code, by its digest.
    Recovery(Digest),
}

impl std::fmt::Debug for Factor {
    /// Without the secret, so that it is in no log.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Factor")
            .field("recovery", &self.recovery.len())
            .finish_non_exhaustive()
    }
}

impl Factor {
    /// A factor with this secret, and its recovery codes, which are kept
    /// nowhere.
    ///
    /// # Errors
    /// If the system gives no random numbers.
    pub fn new(secret: Secret) -> io::Result<(Factor, Vec<String>)> {
        let codes: Vec<String> = (0..RECOVERY_CODES)
            .map(|_| words::<15>())
            .collect::<io::Result<_>>()?;
        let recovery = codes.iter().map(|c| digest(&plain(c))).collect();
        Ok((Factor { secret, recovery }, codes))
    }

    /// Whether `text` is a code of this factor at `now`, in seconds since
    /// 1970. Those of the app are good once, so one that somebody looked at
    /// or caught on its way is worthless: whoever calls this remembers which
    /// step was used.
    pub fn check(&self, text: &str, now: i64) -> Option<Right> {
        if text.len() > MAX_CODE_BYTES {
            return None;
        }
        let text = plain(text);
        if text.len() == DIGITS && text.bytes().all(|b| b.is_ascii_digit()) {
            return step_of(&self.secret, &text, now).map(Right::App);
        }
        // Random, so its digest says nothing about one that is nearly right.
        let id = digest(&text);
        self.recovery.contains(&id).then_some(Right::Recovery(id))
    }

    /// Reads what [`Display`](std::fmt::Display) writes.
    pub fn parse(text: &str) -> Option<Factor> {
        let (secret, codes) = text.strip_prefix("totp:")?.split_once(':')?;
        let recovery: Vec<Digest> = match codes {
            "" => Vec::new(),
            all => all.split(',').map(unhex).collect::<Option<_>>()?,
        };
        (recovery.len() <= RECOVERY_CODES).then_some(Factor {
            secret: unhex(secret)?,
            recovery,
        })
    }
}

impl std::fmt::Display for Factor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "totp:{}:", hex(&self.secret))?;
        for (i, code) in self.recovery.iter().enumerate() {
            let comma = if i == 0 { "" } else { "," };
            write!(f, "{comma}{}", hex(code))?;
        }
        Ok(())
    }
}

/// A new secret.
///
/// # Errors
/// If the system gives no random numbers.
pub fn new_secret() -> io::Result<Secret> {
    random()
}

/// The step whose code of `secret` is `text`: the one at `now`, or the one
/// before or after, for a clock that is a little off and a person who types.
fn step_of(secret: &Secret, text: &str, now: i64) -> Option<i64> {
    let step = now.div_euclid(STEP);
    [step, step - 1, step + 1].into_iter().find(|s| {
        let want = code(secret, *s);
        constant_time::verify_slices_are_equal(want.as_bytes(), text.as_bytes()).is_ok()
    })
}

/// The code of `secret` for a step (RFC 4226, 5.3).
fn code(secret: &Secret, step: i64) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, secret);
    let tag = hmac::sign(&key, &step.to_be_bytes());
    let tag = tag.as_ref();
    // The last four bits say where in it the number is.
    let at = tag.last().map_or(0, |b| usize::from(b & 15));
    let number = tag.get(at..at + 4).unwrap_or_default();
    let number = number.iter().fold(0, |n, b| n << 8 | u32::from(*b)) & 0x7fff_ffff;
    format!("{:0DIGITS$}", number % MODULUS)
}

/// The code of `secret` that an app shows at `now`.
#[cfg(test)]
pub fn code_at(secret: &Secret, now: i64) -> String {
    code(secret, now.div_euclid(STEP))
}

/// `text` as a code is compared: in small letters, and without what people
/// put between them.
fn plain(text: &str) -> String {
    text.chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .flat_map(char::to_lowercase)
        .collect()
}

const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// `secret` as apps take it (RFC 4648, 6): 32 letters and digits.
pub fn base32(secret: &Secret) -> String {
    let (fives, _) = secret.as_chunks::<5>();
    let mut out = String::with_capacity(32);
    for five in fives {
        let bits = five.iter().fold(0_u64, |n, b| n << 8 | u64::from(*b));
        for i in (0..8).rev() {
            let at = usize::try_from(bits >> (i * 5) & 31).unwrap_or(0);
            out.push(char::from(BASE32.get(at).copied().unwrap_or(b'A')));
        }
    }
    out
}

/// The secret that [`base32`] wrote.
pub fn unbase32(text: &str) -> Option<Secret> {
    let (eights, []) = text.as_bytes().as_chunks::<8>() else {
        return None;
    };
    let mut out = [0; 20];
    let (fives, _) = out.as_chunks_mut::<5>();
    if eights.len() != fives.len() {
        return None;
    }
    for (five, eight) in fives.iter_mut().zip(eights) {
        let mut bits = 0_u64;
        for b in eight {
            let at = BASE32.iter().position(|l| l == b)?;
            bits = bits << 5 | u64::try_from(at).ok()?;
        }
        for (i, b) in five.iter_mut().rev().enumerate() {
            *b = u8::try_from(bits >> (i * 8) & 255).ok()?;
        }
    }
    Some(out)
}

/// The link that gives an app the secret of `account`.
pub fn uri(account: &str, secret: &Secret) -> String {
    // The two of what a name may have that mean something in a link.
    let account = account.replace(':', "%3A").replace('+', "%2B");
    format!(
        "otpauth://totp/Wardeon:{account}?secret={}&issuer=Wardeon",
        base32(secret)
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// The secret of the test vectors in RFC 4226 and RFC 6238.
    const RFC: Secret = *b"12345678901234567890";

    #[test]
    fn codes_are_those_of_the_rfcs() {
        // RFC 4226, appendix D.
        let want = [
            "755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583",
            "399871", "520489",
        ];
        for (step, want) in (0..).zip(want) {
            assert_eq!(code(&RFC, step), want);
        }
        // RFC 6238, appendix B, of which these are the last six digits.
        for (now, want) in [
            (59, "287082"),
            (1_111_111_109, "081804"),
            (1_111_111_111, "050471"),
            (1_234_567_890, "005924"),
            (2_000_000_000, "279037"),
            (20_000_000_000, "353130"),
        ] {
            assert_eq!(code_at(&RFC, now), want);
        }
    }

    #[test]
    fn a_code_is_good_for_its_time() {
        let (factor, _) = Factor::new(RFC).unwrap();
        let now = 1_111_111_111;
        let step = now / 30;
        let at = |s: i64| code(&RFC, step + s);
        for (which, right) in [(-2, false), (-1, true), (0, true), (1, true), (2, false)] {
            let want = right.then_some(Right::App(step + which));
            assert_eq!(factor.check(&at(which), now), want, "{which}");
        }
        // As people type it.
        let code = at(0);
        let (a, b) = code.split_at(3);
        let spaced = format!(" {a} {b}\n");
        assert_eq!(factor.check(&spaced, now), Some(Right::App(step)));
        for wrong in ["", "05047", "0504711", "050472", "٠٥٠٤٧١"] {
            assert_eq!(factor.check(wrong, now), None, "{wrong}");
        }
    }

    #[test]
    fn a_recovery_code_is_one_of_the_ten_that_were_given() {
        let (factor, codes) = Factor::new(RFC).unwrap();
        assert_eq!((codes.len(), factor.recovery.len()), (10, 10));
        for (c, kept) in codes.iter().zip(&factor.recovery) {
            assert_eq!(c.len(), "xxxxx-xxxxx-xxxxx".len());
            for typed in [c.clone(), c.to_uppercase(), c.replace('-', " ")] {
                let right = factor.check(&typed, 0);
                assert_eq!(right, Some(Right::Recovery(*kept)), "{typed}");
            }
        }
        let (_, others) = Factor::new(RFC).unwrap();
        assert_eq!(factor.check(others.first().unwrap(), 0), None);
        let long = codes.first().unwrap().replace('-', &" ".repeat(60));
        assert_eq!(factor.check(&long, 0), None, "it is not looked at");
    }

    #[test]
    fn it_reads_back_and_a_damaged_one_does_not() {
        let (mut factor, _) = Factor::new(RFC).unwrap();
        let text = factor.to_string();
        assert!(!text.contains(' '), "{text}");
        assert_eq!(Factor::parse(&text), Some(factor.clone()));
        let more = format!("{text},{}", "0".repeat(64));
        for bad in ["", "totp:", "totp:00:", &text[1..], &text[..99], &more] {
            assert_eq!(Factor::parse(bad), None, "{bad}");
        }
        factor.recovery.clear();
        assert_eq!(Factor::parse(&factor.to_string()), Some(factor.clone()));
        assert!(!format!("{factor:?}").contains("49"), "{factor:?}");
    }

    #[test]
    fn base32_is_that_of_the_rfc() {
        // RFC 4648 has no vector of 20 bytes; this is the usual one of RFC
        // 6238's secret.
        let text = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        assert_eq!(base32(&RFC), text);
        assert_eq!(unbase32(text), Some(RFC));
        let secret = new_secret().unwrap();
        assert_ne!(secret, new_secret().unwrap());
        assert_eq!(unbase32(&base32(&secret)), Some(secret));
        for bad in [
            "",
            "GEZDGNBV",
            &text[1..],
            &text.to_lowercase(),
            &text.replace('G', "1"),
        ] {
            assert_eq!(unbase32(bad), None, "{bad}");
        }
    }

    #[test]
    fn the_link_says_whose_it_is() {
        assert_eq!(
            uri("gembit+siem@example.com", &RFC),
            "otpauth://totp/Wardeon:gembit%2Bsiem@example.com\
             ?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Wardeon"
        );
    }
}
