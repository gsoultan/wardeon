// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What a release says of itself, and whether to believe it.

use std::fmt;
use std::io::{self, Read, Write};

use aws_lc_rs::digest::{Context, SHA256, digest};
use aws_lc_rs::signature::{ED25519, UnparsedPublicKey};

/// The file that names a release's version and files, and its signature: 128
/// hex digits.
pub const RELEASE: &str = "wardeon-release.txt";
/// See [`RELEASE`].
pub const SIGNATURE: &str = "wardeon-release.sig";

/// The first line. One that a program does not know is of a release it
/// cannot read, and that people have to install themselves.
const HEAD: &str = "wardeon-release 1";
/// The most a [`RELEASE`] takes.
pub const MAX_RELEASE_BYTES: usize = 64 * 1024;
/// The most one of its files takes.
pub const MAX_FILE_BYTES: u64 = 64 << 20;
const MAX_FILES: usize = 64;
/// How much of a file is copied at once.
const PIECE: usize = 64 * 1024;
const MAX_NAME_BYTES: usize = 128;

/// A version, such as 1.2.3. Later ones are greater.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version(u32, u32, u32);

impl Version {
    /// Later than any other.
    pub const MAX: Version = Version(u32::MAX, u32::MAX, u32::MAX);

    /// Reads `text`, which is three numbers and nothing else: there is no
    /// order among names such as `rc1` that everybody would guess.
    #[must_use]
    pub fn parse(text: &str) -> Option<Version> {
        let mut parts = text.split('.').map(|p| {
            let plain = p.bytes().all(|b| b.is_ascii_digit()) && (p == "0" || !p.starts_with('0'));
            p.parse().ok().filter(|_| plain)
        });
        let v = Version(parts.next()??, parts.next()??, parts.next()??);
        parts.next().is_none().then_some(v)
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.0, self.1, self.2)
    }
}

/// How packages call the processor this program is for.
#[must_use]
pub fn arch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    }
}

/// How the name of a package for this system ends. On Windows that is the
/// program itself (ADR 0014).
pub const ENDING: &str = if cfg!(windows) { ".exe" } else { ".deb" };

/// One file of a release.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct File {
    /// Its name: letters, digits and `. _ + -`, so no folder.
    pub name: String,
    /// Its size in bytes.
    pub size: u64,
    /// Its SHA-256.
    pub hash: [u8; 32],
}

impl File {
    /// Says what `name` with `bytes` in it is in a release.
    #[must_use]
    pub fn of(name: &str, bytes: &[u8]) -> File {
        let mut hash = [0; 32];
        hash.copy_from_slice(digest(&SHA256, bytes).as_ref());
        File {
            name: name.to_owned(),
            size: bytes.len() as u64,
            hash,
        }
    }

    /// Whether `bytes` are what the release says they are.
    #[must_use]
    pub fn is(&self, bytes: &[u8]) -> bool {
        self.is_hashed(bytes.len() as u64, &{
            let mut c = Context::new(&SHA256);
            c.update(bytes);
            c
        })
    }

    /// Copies `from` to `to` and says whether that is what the release says
    /// it is. It stops at what is longer, so that is not copied in full.
    ///
    /// # Errors
    /// If one cannot be read, or the other not written.
    pub fn copy(&self, from: impl Read, mut to: impl Write) -> io::Result<bool> {
        let mut from = from.take(self.size.saturating_add(1));
        let mut hash = Context::new(&SHA256);
        let mut size = 0;
        let mut piece = vec![0; PIECE];
        loop {
            let n = match from.read(&mut piece) {
                Ok(0) => return Ok(self.is_hashed(size, &hash)),
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            let read = piece.get(..n).unwrap_or_default();
            hash.update(read);
            to.write_all(read)?;
            size += n as u64;
        }
    }

    /// The same, for `size` bytes that went through `hash` one by one.
    #[must_use]
    pub fn is_hashed(&self, size: u64, hash: &Context) -> bool {
        size == self.size && hash.clone().finish().as_ref() == self.hash
    }
}

/// One version of Wardeon.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Release {
    /// Its version.
    pub version: Version,
    /// The least version that can go to it in one step.
    pub needs: Option<Version>,
    /// Its files.
    pub files: Vec<File>,
}

impl Release {
    /// Reads `text`, once `signature` shows that one of `keys` signed it.
    ///
    /// # Errors
    /// If none did, or this program cannot read it.
    pub fn verify(text: &[u8], signature: &[u8], keys: &Keys) -> Result<Release, String> {
        keys.verify(text, signature)?;
        Release::parse(text)
    }

    fn parse(text: &[u8]) -> Result<Release, String> {
        if text.len() > MAX_RELEASE_BYTES {
            return Err(format!("it is over {MAX_RELEASE_BYTES} bytes"));
        }
        let text = std::str::from_utf8(text).map_err(|_| "it is not text")?;
        let mut lines = text.lines();
        if lines.next() != Some(HEAD) {
            return Err("it is of a kind this version cannot read; install it by hand".into());
        }
        let (mut version, mut needs, mut files) = (None, None, Vec::new());
        for line in lines {
            let bad = || format!("{line:?} makes no sense");
            let mut words = line.split(' ');
            match (words.next(), words.next(), words.next(), words.next()) {
                (Some("version"), Some(v), None, _) if version.is_none() => {
                    version = Some(Version::parse(v).ok_or_else(bad)?);
                }
                (Some("needs"), Some(v), None, _) if needs.is_none() => {
                    needs = Some(Version::parse(v).ok_or_else(bad)?);
                }
                (Some("file"), Some(size), Some(hash), Some(name)) if words.next().is_none() => {
                    files.push(file(size, hash, name).ok_or_else(bad)?);
                }
                (Some("version" | "needs" | "file"), ..) => return Err(bad()),
                // Said for later versions, which this one goes to like any.
                _ => {}
            }
        }
        if files.len() > MAX_FILES {
            return Err(format!("it has more than {MAX_FILES} files"));
        }
        Ok(Release {
            version: version.ok_or("it has no version")?,
            needs,
            files,
        })
    }

    /// The package of `part`, such as `wardeon-hub`, for `arch` and this
    /// system.
    #[must_use]
    pub fn package(&self, part: &str, arch: &str) -> Option<&File> {
        let name = format!("{part}_{}_{arch}{ENDING}", self.version);
        self.files.iter().find(|f| f.name == name)
    }

    /// Whether a program of version `have` may go to this one.
    ///
    /// # Errors
    /// If not, with why.
    pub fn follows(&self, have: Version) -> Result<(), String> {
        let v = self.version;
        if v <= have {
            return Err(format!("{v} is not later than {have}"));
        }
        match self.needs {
            Some(n) if n > have => Err(format!("{v} needs {n} first, and this is {have}")),
            _ => Ok(()),
        }
    }
}

/// As it is written and signed.
impl fmt::Display for Release {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "{HEAD}\nversion {}", self.version)?;
        if let Some(n) = self.needs {
            writeln!(f, "needs {n}")?;
        }
        for file in &self.files {
            writeln!(f, "file {} {} {}", file.size, hex(&file.hash), file.name)?;
        }
        Ok(())
    }
}

fn file(size: &str, hash: &str, name: &str) -> Option<File> {
    let ok = |b: u8| b.is_ascii_alphanumeric() || b"._+-".contains(&b);
    let fits = !name.is_empty() && name.len() <= MAX_NAME_BYTES && !name.starts_with('.');
    Some(File {
        name: (fits && name.bytes().all(ok)).then(|| name.to_owned())?,
        size: size.parse().ok().filter(|s| *s <= MAX_FILE_BYTES)?,
        hash: unhex(hash)?,
    })
}

/// The public keys that releases are believed for.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Keys(Vec<[u8; 32]>);

impl Keys {
    /// Those compiled into this program.
    #[must_use]
    pub fn built_in() -> Keys {
        Keys::parse(include_str!(concat!(env!("OUT_DIR"), "/release-keys.txt")))
    }

    /// Those in `text`, one a line in hex. Other lines say something about
    /// them.
    #[must_use]
    pub fn parse(text: &str) -> Keys {
        Keys(text.lines().filter_map(unhex).collect())
    }

    /// Whether there is none, so that nothing can be believed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Those of who publishes what is known of vulnerabilities, and nothing
    /// that runs: what signs that is used every day, by a machine.
    #[must_use]
    pub fn of_lists() -> Keys {
        Keys::parse(include_str!(concat!(env!("OUT_DIR"), "/list-keys.txt")))
    }

    /// Whether `key`, in hex, is one of them.
    #[must_use]
    pub fn has(&self, key: &str) -> bool {
        unhex(key).is_some_and(|key| self.0.contains(&key))
    }

    /// Checks that one of them made `signature`, which is in hex, of `text`.
    ///
    /// # Errors
    /// If none did.
    pub fn verify(&self, text: &[u8], signature: &[u8]) -> Result<(), String> {
        if self.0.is_empty() {
            return Err("this program knows no key that signs it".into());
        }
        let signature = std::str::from_utf8(signature)
            .ok()
            .and_then(|s| unhex::<64>(s.trim_end()));
        let signed = signature.is_some_and(|s| {
            let by = |k: &[u8; 32]| UnparsedPublicKey::new(&ED25519, k).verify(text, &s).is_ok();
            self.0.iter().any(by)
        });
        if !signed {
            return Err("it is not signed with a key of Wardeon's".into());
        }
        Ok(())
    }
}

/// `bytes` in hex.
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    use fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// What [`hex`] wrote.
#[must_use]
pub fn unhex<const N: usize>(text: &str) -> Option<[u8; N]> {
    if text.len() != N * 2 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0; N];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(text.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::testing::{Signer, release};

    fn v(text: &str) -> Version {
        Version::parse(text).unwrap()
    }

    #[test]
    fn a_file_is_copied_in_pieces_and_known_by_all_of_them() {
        let bytes: Vec<u8> = (0..PIECE * 2 + 5).map(|i| (i % 251) as u8).collect();
        let f = File::of("list", &bytes);
        let mut to = Vec::new();
        assert!(f.copy(bytes.as_slice(), &mut to).unwrap());
        assert_eq!(to, bytes);
        let mut other = bytes.clone();
        *other.last_mut().unwrap() ^= 1;
        let first = bytes.chunks(PIECE).next().unwrap();
        for not in [&other, first, &[]] {
            assert!(!f.copy(not, io::sink()).unwrap());
        }
        // What never ends is not copied for ever.
        let mut to = Vec::new();
        assert!(!f.copy(io::repeat(0), &mut to).unwrap());
        assert_eq!(to.len() as u64, f.size + 1);
        struct Broken;
        impl Read for Broken {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::ErrorKind::PermissionDenied.into())
            }
        }
        assert!(f.copy(Broken, io::sink()).is_err());
    }

    #[test]
    fn versions_are_three_numbers_in_their_order() {
        let mut all = ["0.10.0", "0.9.9", "1.0.0", "0.9.10"].map(v);
        all.sort();
        assert_eq!(
            all.map(|v| v.to_string()),
            ["0.9.9", "0.9.10", "0.10.0", "1.0.0"]
        );
        for bad in [
            "",
            "1",
            "1.2",
            "1.2.3.4",
            "1.2.3-rc1",
            "01.2.3",
            "1..3",
            "+1.2.3",
            "1.2.4294967296",
            " 1.2.3",
            "1.2.3\n",
        ] {
            assert_eq!(Version::parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn a_release_is_read_as_it_was_written() {
        let r = release(
            "1.2.3",
            &[
                ("wardeon-hub", "amd64", b"hub"),
                ("wardeon-agent", "arm64", b"agent"),
            ],
        );
        let r = Release {
            needs: Some(v("1.0.0")),
            ..r
        };
        assert_eq!(Release::parse(r.to_string().as_bytes()), Ok(r.clone()));
        let f = r.package("wardeon-hub", "amd64").unwrap();
        assert!(f.is(b"hub") && !f.is(b"hUb") && !f.is(b"hub "));
        let longer = File {
            size: 4,
            ..f.clone()
        };
        assert!(!longer.is(b"hub"));
        assert_eq!(r.package("wardeon-hub", "arm64"), None);
        assert_eq!(r.package("wardeon-agent", "amd64"), None);
    }

    #[test]
    fn only_what_a_known_key_signed_is_believed() {
        let (ours, theirs) = (Signer::new(1), Signer::new(2));
        let text = release("1.2.3", &[]).to_string();
        let check = |text: &str, sig: &str, keys: &Keys| {
            Release::verify(text.as_bytes(), sig.as_bytes(), keys).map(|r| r.version)
        };
        let sig = ours.sign(&text);
        assert_eq!(check(&text, &sig, &ours.keys()), Ok(v("1.2.3")));
        // As a file, with a new line at its end.
        assert!(check(&text, &format!("{sig}\n"), &ours.keys()).is_ok());
        // While keys change, there are two.
        let both = Keys::parse(&format!(
            "# old\n{}\n# new\n{}\n",
            theirs.public(),
            ours.public()
        ));
        assert!(check(&text, &sig, &both).is_ok());

        let e = check(&text, &theirs.sign(&text), &ours.keys()).unwrap_err();
        assert!(e.contains("not signed"), "{e}");
        for (text, sig) in [
            (text.replace("1.2.3", "1.2.4"), sig.clone()),
            (format!("{text}\n"), sig.clone()),
            (text.clone(), String::new()),
            (text.clone(), sig.replace('a', "b")),
            (text.clone(), "é".repeat(64)),
        ] {
            assert!(check(&text, &sig, &ours.keys()).is_err(), "{text} {sig}");
        }
        let e = check(&text, &sig, &Keys::default()).unwrap_err();
        assert!(e.contains("no key"), "{e}");
    }

    #[test]
    fn what_makes_no_sense_is_refused_though_it_is_signed() {
        let hash = "0".repeat(64);
        for bad in [
            "file 1 HASH ../wardeon-hub",
            "file 1 HASH a/b",
            "file 1 HASH .hidden",
            "file 1 HASH ",
            "file 1 HASH a b",
            "file -1 HASH a",
            "file 67108865 HASH a",
            "file 1 00 a",
            "file 1 HASH",
            "version 1.2.4",
            "needs 1",
        ] {
            let text = format!("{HEAD}\nversion 1.2.3\n{}\n", bad.replace("HASH", &hash));
            assert!(Release::parse(text.as_bytes()).is_err(), "{bad}");
        }
        assert!(Release::parse(b"wardeon-release 2\nversion 1.2.3\n").is_err());
        assert!(
            Release::parse(b"wardeon-release 1\n").is_err(),
            "no version"
        );
        assert!(Release::parse(b"\xff").is_err());
        let mut long = format!("{HEAD}\nversion 1.2.3\n");
        long.push_str(&"\n".repeat(MAX_RELEASE_BYTES - long.len()));
        assert!(Release::parse(long.as_bytes()).is_ok());
        long.push('\n');
        assert!(Release::parse(long.as_bytes()).is_err());
        let many = "file 1 HASH a\n"
            .replace("HASH", &hash)
            .repeat(MAX_FILES + 1);
        assert!(Release::parse(format!("{HEAD}\nversion 1.2.3\n{many}").as_bytes()).is_err());
        // What a later version adds for those after it.
        let more = Release::parse(b"wardeon-release 1\nversion 1.2.3\nmood good\n\n");
        assert_eq!(more.map(|r| r.version), Ok(v("1.2.3")));
    }

    #[test]
    fn it_goes_forward_only_and_not_past_a_version_that_must_come_first() {
        let r = release("1.2.3", &[]);
        assert_eq!(r.follows(v("1.2.2")), Ok(()));
        for have in ["1.2.3", "1.2.4", "2.0.0"] {
            assert!(r.follows(v(have)).is_err(), "{have}");
        }
        let r = Release {
            needs: Some(v("1.2.0")),
            ..r
        };
        assert_eq!(r.follows(v("1.2.0")), Ok(()));
        let e = r.follows(v("1.1.9")).unwrap_err();
        assert!(e.contains("needs 1.2.0 first"), "{e}");
    }
}
