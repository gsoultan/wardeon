// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The folder in which the hub or an agent leaves a release for the service
//! that installs it.

use std::io::{self, Read as _, Write as _};
use std::path::Path;

use crate::release::{Keys, MAX_RELEASE_BYTES, RELEASE, Release, SIGNATURE};

/// The file whose change starts the service.
const ASK: &str = "ask";

/// A release with what shows that it is one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signed {
    /// What it says.
    pub release: Release,
    /// The same as it was signed.
    pub text: Vec<u8>,
    /// Its signature.
    pub signature: Vec<u8>,
}

impl Signed {
    /// `text`, once `signature` shows that one of `keys` signed it.
    ///
    /// # Errors
    /// See [`Release::verify`].
    pub fn new(text: Vec<u8>, signature: Vec<u8>, keys: &Keys) -> Result<Signed, String> {
        Ok(Signed {
            release: Release::verify(&text, &signature, keys)?,
            text,
            signature,
        })
    }

    /// The release that is in `dir`.
    ///
    /// # Errors
    /// If there is none, or none to believe.
    pub fn read(dir: &Path, keys: &Keys) -> Result<Signed, String> {
        let read = |name: &str| {
            let path = dir.join(name);
            read(&path, MAX_RELEASE_BYTES as u64).map_err(|e| format!("{}: {e}", path.display()))
        };
        Signed::new(read(RELEASE)?, read(SIGNATURE)?, keys)
    }

    /// Writes the release into `dir`.
    ///
    /// # Errors
    /// If it cannot be written.
    pub fn write(&self, dir: &Path) -> io::Result<()> {
        put(dir, SIGNATURE, &self.signature)?;
        put(dir, RELEASE, &self.text)
    }
}

/// Makes `dir` if it is not there, for its owner only, and empties it: what
/// an update that was cut off left is of no use.
///
/// # Errors
/// If that cannot be done.
pub fn empty(dir: &Path) -> io::Result<()> {
    #[cfg_attr(not(unix), expect(unused_mut))]
    let mut new = std::fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut new, 0o700);
    match new.create(dir) {
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        done => return done,
    }
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            std::fs::remove_dir_all(entry.path())?;
        } else {
            std::fs::remove_file(entry.path())?;
        }
    }
    Ok(())
}

/// Asks the service to install what is in `dir`. Whatever it needs must be
/// there.
///
/// # Errors
/// If the file it waits for cannot be written.
pub fn ask(dir: &Path) -> io::Result<()> {
    put(dir, ASK, b"")
}

/// Writes one file of `dir`, whole or not at all.
fn put(dir: &Path, name: &str, bytes: &[u8]) -> io::Result<()> {
    let new = dir.join(format!("{name}.new"));
    let mut f = std::fs::File::create(&new)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    std::fs::rename(&new, dir.join(name))
}

/// Reads a file of at most `most` bytes. Whoever owns the folder may have put
/// something else there, which must not make the reader wait or run out of
/// memory.
pub(crate) fn read(path: &Path, most: u64) -> io::Result<Vec<u8>> {
    let odd = |what: &str| io::Error::new(io::ErrorKind::InvalidData, what.to_owned());
    if !std::fs::symlink_metadata(path)?.is_file() {
        return Err(odd("not a file"));
    }
    let mut bytes = Vec::new();
    let file = std::fs::File::open(path)?;
    file.take(most + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > most {
        return Err(odd("larger than it should be"));
    }
    Ok(bytes)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::testing::{Dir, Signer, release};

    #[test]
    fn a_release_is_believed_from_a_folder_only_while_nobody_changes_it() {
        let (dir, signer) = (Dir::new(), Signer::new(1));
        let from = dir.path().join("update");
        empty(&from).unwrap();
        assert!(
            Signed::read(&from, &signer.keys()).is_err(),
            "nothing there"
        );
        let text = release("1.2.3", &[]).to_string();
        let signature = signer.sign(&text).into_bytes();
        let signed = Signed::new(text.into_bytes(), signature, &signer.keys()).unwrap();
        signed.write(&from).unwrap();
        assert_eq!(Signed::read(&from, &signer.keys()), Ok(signed.clone()));

        let path = from.join(RELEASE);
        std::fs::write(&path, [&signed.text[..], b"\n"].concat()).unwrap();
        assert!(Signed::read(&from, &signer.keys()).is_err());
        // The empty folder again, with nothing of before.
        std::fs::create_dir(from.join("pack")).unwrap();
        empty(&from).unwrap();
        assert_eq!(std::fs::read_dir(&from).unwrap().count(), 0);
    }

    #[test]
    #[cfg(unix)]
    fn what_is_not_a_file_of_the_right_size_is_not_read() {
        let dir = Dir::new();
        let path = dir.path().join("a");
        std::fs::write(&path, "1234").unwrap();
        assert_eq!(read(&path, 4).unwrap(), b"1234");
        assert!(read(&path, 3).is_err());
        let link = dir.path().join("b");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(read(&link, 4).is_err());
        assert!(read(dir.path(), 4).is_err());
    }
}
