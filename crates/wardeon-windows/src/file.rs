// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What tells a file from another one, and what about it changes.

use std::cell::RefCell;
use std::ffi::{OsString, c_void};
use std::fs::File;
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};

use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_COMPLETE_IF_OPLOCKED, FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN,
    FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT, NTCREATEFILE_CREATE_OPTIONS,
    NtCreateFile,
};
use windows_sys::Win32::Foundation::{
    ERROR_INSUFFICIENT_BUFFER, INVALID_HANDLE_VALUE, LocalFree, OBJ_CASE_INSENSITIVE,
    RtlNtStatusToDosError, STATUS_OPLOCK_BREAK_IN_PROGRESS, UNICODE_STRING,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    DACL_SECURITY_INFORMATION, EqualSid, GROUP_SECURITY_INFORMATION, GetKernelObjectSecurity,
    GetSecurityDescriptorLength, GetSecurityDescriptorOwner, GetTokenInformation, IsWellKnownSid,
    LookupAccountSidW, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, SECURITY_QUALITY_OF_SERVICE, SecurityIdentification,
    SetFileSecurityW, TOKEN_QUERY, TOKEN_USER, TokenUser, WinBuiltinAdministratorsSid,
    WinLocalSystemSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_ATTRIBUTE_TAG_INFO, FILE_BASIC_INFO, FILE_GENERIC_READ, FILE_ID_INFO, FILE_LIST_DIRECTORY,
    FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_STANDARD_INFO,
    FileAttributeTagInfo, FileBasicInfo, FileIdInfo, FileStandardInfo, FindClose, FindFirstFileW,
    GetFileInformationByHandleEx, READ_CONTROL, SYNCHRONIZE, WIN32_FIND_DATAW,
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::wide::{EXACT, KERNEL, exact, narrow, wide};
use crate::{Owned, check};

/// From 1601, where Windows begins to count, to 1970, in steps of 100 ns.
const TO_1970: i64 = 116_444_736_000_000_000;
/// The parts of a security descriptor that say who may do what: all but
/// what is written down when somebody does.
const SECURITY: u32 =
    OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
/// The bit in the attributes of a folder.
pub const DIRECTORY: u32 = FILE_ATTRIBUTE_DIRECTORY;
/// The bit in a tag that says that a file stands for another one. Others say
/// that it is kept in some special way, such as in a cloud.
const LEADS_ON: u32 = 0x2000_0000;
/// The longest one read. Windows allows no longer list of rights than this.
const MAX_SECURITY: u32 = 128 * 1024;

/// What a file is like.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Facts {
    /// The disk it is on, and its number there, which another file may have
    /// once it is gone.
    pub volume: u64,
    /// See [`volume`](Self::volume).
    pub id: u64,
    /// The `FILE_ATTRIBUTE_` bits.
    pub attributes: u32,
    /// Whether it leads somewhere else: a link, or a folder that stands for
    /// another one (a junction).
    pub link: bool,
    /// In bytes.
    pub size: u64,
    /// When its content last changed, in nanoseconds since 1970. Whoever
    /// may write to it can set this.
    pub written: i64,
    /// When anything about it last changed, its rights included. A program
    /// has to go out of its way to set this.
    pub changed: i64,
}

/// Who may do what with a file, as Windows keeps it, for one file after
/// another. Empty if it could not be read.
#[derive(Clone, Debug, Default)]
pub struct Security {
    /// Whole from its start on, or `len` is 0. Of numbers because Windows
    /// wants it at an even address.
    words: Vec<u32>,
    len: usize,
}

impl Security {
    /// The same bytes as long as nothing about it changes.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        let most = self.words.len() * size_of::<u32>();
        // SAFETY: so many bytes are there, and any of them is a `u8`.
        unsafe { std::slice::from_raw_parts(self.words.as_ptr().cast(), self.len.min(most)) }
    }

    fn at(&self) -> PSECURITY_DESCRIPTOR {
        self.words.as_ptr().cast_mut().cast()
    }

    fn read(&mut self, file: &File) {
        let mut room = 1024u32;
        self.len = 0;
        loop {
            self.words.resize(room.div_ceil(4) as usize, 0);
            let mut needed = 0;
            // SAFETY: the handle is open for as long as `file` is borrowed,
            // and there is room for `room` bytes.
            let done = check(unsafe {
                GetKernelObjectSecurity(
                    file.as_raw_handle(),
                    SECURITY,
                    self.words.as_mut_ptr().cast(),
                    room,
                    &raw mut needed,
                )
            });
            let short = i32::try_from(ERROR_INSUFFICIENT_BUFFER).ok();
            match done {
                Ok(()) => {
                    // SAFETY: Windows has just written a whole one there.
                    self.len = unsafe { GetSecurityDescriptorLength(self.at()) } as usize;
                    return;
                }
                Err(e) if e.raw_os_error() == short && needed > room && needed <= MAX_SECURITY => {
                    room = needed;
                }
                Err(_) => return,
            }
        }
    }

    /// The same in words.
    #[must_use]
    pub fn rights(&self) -> Option<Rights> {
        if self.len == 0 {
            return None;
        }
        let mut out = null_mut();
        // SAFETY: a whole descriptor is there, which is only read, and Windows
        // puts at `out` where it has put the text.
        check(unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                self.at(),
                SDDL_REVISION_1,
                SECURITY,
                &raw mut out,
                null_mut(),
            )
        })
        .ok()?;
        // SAFETY: it is a text with a 0 at its end, ours until it is freed.
        let text = unsafe { taken(out) };
        // `O:S-1-5-21-…G:…`, where nobody knows who that is.
        let owner = self.owner().unwrap_or_else(|| {
            let rest = text.strip_prefix("O:").unwrap_or_default();
            rest.split("G:").next().unwrap_or_default().to_owned()
        });
        Some(Rights { owner, text })
    }

    /// Whether the file belongs to the system, to its administrators, or to
    /// whoever runs this program. Whoever a file belongs to may change it, or
    /// let others do that.
    ///
    /// # Errors
    /// If Windows does not say who runs it.
    pub fn is_trusted(&self) -> io::Result<bool> {
        if self.len == 0 {
            return Ok(false);
        }
        let (mut sid, mut default) = (null_mut(), 0);
        // SAFETY: a whole descriptor is there. `sid` leads into it.
        check(unsafe { GetSecurityDescriptorOwner(self.at(), &raw mut sid, &raw mut default) })?;
        if sid.is_null() {
            return Ok(false);
        }
        // SAFETY: `sid` leads into the descriptor, which is still there.
        let is = |known| unsafe { IsWellKnownSid(sid, known) } != 0;
        if is(WinLocalSystemSid) || is(WinBuiltinAdministratorsSid) {
            return Ok(true);
        }
        let mut token = null_mut();
        // SAFETY: this process is always there, and Windows puts a handle at
        // `token`, which is ours.
        check(unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) })?;
        let token = Owned(token);
        // Room for the structure and the longest name (68 bytes) it leads to.
        let mut me = [TOKEN_USER::default(); 8];
        let mut needed = 0;
        // SAFETY: the token is open, and there is as much room as is said.
        check(unsafe {
            GetTokenInformation(
                token.0,
                TokenUser,
                me.as_mut_ptr().cast(),
                u32::try_from(size_of_val(&me)).unwrap_or(0),
                &raw mut needed,
            )
        })?;
        // SAFETY: both lead to whole names, in buffers that are still there.
        Ok(me
            .first()
            .is_some_and(|m| unsafe { EqualSid(sid, m.User.Sid) } != 0))
    }

    fn owner(&self) -> Option<String> {
        let (mut sid, mut default) = (null_mut(), 0);
        // SAFETY: a whole descriptor is there. `sid` leads into it.
        check(unsafe { GetSecurityDescriptorOwner(self.at(), &raw mut sid, &raw mut default) })
            .ok()?;
        if sid.is_null() {
            return None;
        }
        // There are no longer names than these.
        let (mut name, mut domain) = ([0u16; 257], [0u16; 257]);
        let (mut a, mut b, mut kind) = (257, 257, 0);
        // SAFETY: `sid` leads into the descriptor, which is still there, and
        // both buffers have as much room as is said.
        check(unsafe {
            LookupAccountSidW(
                null(),
                sid,
                name.as_mut_ptr(),
                &raw mut a,
                domain.as_mut_ptr(),
                &raw mut b,
                &raw mut kind,
            )
        })
        .ok()?;
        let [name, domain] = [name, domain].map(|b| narrow(&b).to_string_lossy().into_owned());
        Some(if domain.is_empty() {
            name
        } else {
            format!("{domain}\\{name}")
        })
    }
}

/// `at`, as Windows counts it, in nanoseconds since 1970.
fn nanos(at: i64) -> i64 {
    at.saturating_sub(TO_1970).saturating_mul(100)
}

/// One kind of information about a file that is open.
///
/// # Safety
/// `T` must be the structure that belongs to `class`, and any bytes a value
/// of it.
unsafe fn info<T: Default>(file: &File, class: i32) -> io::Result<T> {
    let mut out = T::default();
    let size = u32::try_from(size_of::<T>()).unwrap_or(0);
    // SAFETY: the handle is open for as long as `file` is borrowed, and there
    // is room for `size` bytes at `out`, which the caller says may be any.
    check(unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            class,
            (&raw mut out).cast::<c_void>(),
            size,
        )
    })?;
    Ok(out)
}

/// What the open file `file` is like.
///
/// # Errors
/// If its file system does not say.
pub fn facts(file: &File) -> io::Result<Facts> {
    // SAFETY: this is the structure for `FileBasicInfo`, all numbers.
    let basic: FILE_BASIC_INFO = unsafe { info(file, FileBasicInfo) }?;
    // SAFETY: this is the structure for `FileStandardInfo`. The two `bool`s
    // at its end are written by Windows, as 0 or 1.
    let standard: FILE_STANDARD_INFO = unsafe { info(file, FileStandardInfo) }?;
    // SAFETY: this is the structure for `FileIdInfo`, all numbers.
    let id: FILE_ID_INFO = unsafe { info(file, FileIdInfo) }?;
    // A file system without these has no links either.
    let link = basic.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        // SAFETY: this is the structure for `FileAttributeTagInfo`, all numbers.
        && unsafe { info::<FILE_ATTRIBUTE_TAG_INFO>(file, FileAttributeTagInfo) }
            .is_ok_and(|t| t.ReparseTag & LEADS_ON != 0);
    // On NTFS the upper half is 0.
    let whole = u128::from_le_bytes(id.FileId.Identifier);
    let [low, high] = [whole, whole >> 64].map(|n| u64::try_from(n & u128::from(u64::MAX)));
    Ok(Facts {
        volume: id.VolumeSerialNumber,
        id: low.unwrap_or(0) ^ high.unwrap_or(0).rotate_left(32),
        attributes: basic.FileAttributes,
        link,
        size: u64::try_from(standard.EndOfFile).unwrap_or(0),
        written: nanos(basic.LastWriteTime),
        changed: nanos(basic.ChangeTime),
    })
}

thread_local! {
    /// The path of the last file, as Windows was given it, so that looking at
    /// one after another allocates nothing.
    static PATH: RefCell<Vec<u16>> = const { RefCell::new(Vec::new()) };
}

/// What is at `path` is like, a link itself and not what it leads to. Puts
/// who may do what with it in `security`, or nothing if that cannot be read.
///
/// # Errors
/// If nothing is there, or it cannot be looked at.
pub fn facts_at(path: &Path, security: &mut Security) -> io::Result<Facts> {
    let open = |access| open_at(path, access, FILE_OPEN_REPARSE_POINT).map(|(file, _)| file);
    security.len = 0;
    let file = match open(FILE_READ_ATTRIBUTES | READ_CONTROL) {
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => open(FILE_READ_ATTRIBUTES)?,
        file => {
            let file = file?;
            security.read(&file);
            file
        }
    };
    facts(&file)
}

/// The same without who may do what.
///
/// # Errors
/// If nothing is there, or it cannot be looked at.
pub fn facts_itself(path: &Path) -> io::Result<Facts> {
    facts(&open_at(path, FILE_READ_ATTRIBUTES, FILE_OPEN_REPARSE_POINT)?.0)
}

/// What the file at `path` is like, or the one that a link there leads to.
///
/// # Errors
/// If nothing is there, or it cannot be looked at.
pub fn facts_behind(path: &Path) -> io::Result<Facts> {
    facts(&open_at(path, FILE_READ_ATTRIBUTES, 0)?.0)
}

/// Opens the file at `path` to read it. What is found there may be another
/// one than was looked at, so compare its [`facts`].
///
/// # Errors
/// If it cannot be opened, or somebody has to be asked first: whoever holds
/// an "oplock" on a file is asked to give it up when another one opens it, and
/// may never answer.
pub fn open(path: &Path) -> io::Result<File> {
    match open_at(path, FILE_GENERIC_READ, FILE_NON_DIRECTORY_FILE)? {
        (file, false) => Ok(file),
        (_, true) => Err(io::ErrorKind::ResourceBusy.into()),
    }
}

/// Opens what is at exactly `path`, without waiting for anybody. Says too
/// whether somebody was asked to let go of it, and has not yet.
///
/// If a link leads to a way to another program (a pipe), that one learns who
/// asks and cannot act in their name.
fn open_at(path: &Path, access: u32, how: NTCREATEFILE_CREATE_OPTIONS) -> io::Result<(File, bool)> {
    PATH.with_borrow_mut(|buf| {
        exact(path, KERNEL, buf)?;
        open_exactly(buf, access, how | FILE_SYNCHRONOUS_IO_NONALERT)
    })
}

/// Opens the folder at exactly `path` to be told of changes in it, and not
/// what a link there leads to.
///
/// # Errors
/// If there is none, or it may not be read.
pub(crate) fn open_folder(path: &Path) -> io::Result<File> {
    PATH.with_borrow_mut(|buf| {
        exact(path, KERNEL, buf)?;
        let how = FILE_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT;
        let access = FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES;
        Ok(open_exactly(buf, access, how)?.0)
    })
}

fn open_exactly(
    path: &mut [u16],
    access: u32,
    how: NTCREATEFILE_CREATE_OPTIONS,
) -> io::Result<(File, bool)> {
    let bytes = u16::try_from(size_of_val(path));
    let bytes = bytes.map_err(|_| io::ErrorKind::InvalidFilename)?;
    let name = UNICODE_STRING {
        Length: bytes,
        MaximumLength: bytes,
        Buffer: path.as_mut_ptr(),
    };
    let trust = SECURITY_QUALITY_OF_SERVICE {
        Length: u32::try_from(size_of::<SECURITY_QUALITY_OF_SERVICE>()).unwrap_or(0),
        ImpersonationLevel: SecurityIdentification,
        ..SECURITY_QUALITY_OF_SERVICE::default()
    };
    let what = OBJECT_ATTRIBUTES {
        Length: u32::try_from(size_of::<OBJECT_ATTRIBUTES>()).unwrap_or(0),
        ObjectName: &raw const name,
        Attributes: OBJ_CASE_INSENSITIVE,
        SecurityQualityOfService: &raw const trust,
        ..OBJECT_ATTRIBUTES::default()
    };
    let (mut handle, mut said) = (null_mut(), IO_STATUS_BLOCK::default());
    // SAFETY: `what` leads to `name` and `trust`, and `name` to `path` with its
    // length. All of them are there until this returns, and the kernel writes
    // to `handle` and `said` only before that: the call waits for no answer.
    let status = unsafe {
        NtCreateFile(
            &raw mut handle,
            access | SYNCHRONIZE,
            &raw const what,
            &raw mut said,
            null(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            FILE_OPEN,
            how | FILE_COMPLETE_IF_OPLOCKED,
            null(),
            0,
        )
    };
    if status < 0 {
        // SAFETY: a call with a number.
        let code = unsafe { RtlNtStatusToDosError(status) };
        return Err(io::Error::from_raw_os_error(code.cast_signed()));
    }
    // SAFETY: it was just opened, and nobody else has it.
    let file = unsafe { File::from_raw_handle(handle) };
    // SAFETY: the kernel has filled it in, and either field is a number.
    let said = unsafe { said.Anonymous.Status };
    let asked = [status, said].contains(&STATUS_OPLOCK_BREAK_IN_PROGRESS);
    Ok((file, asked))
}

/// `path` for the functions of the standard library, which then take it as it
/// is. The path itself, if it is none that begins with a disk or a server.
#[must_use]
pub fn as_it_is(path: &Path) -> PathBuf {
    let mut buf = Vec::new();
    match exact(path, EXACT, &mut buf) {
        Ok(()) => OsString::from_wide(&buf).into(),
        Err(_) => path.to_path_buf(),
    }
}

/// Who may do what with a file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rights {
    /// Whose it is, such as `BUILTIN\Administrators`, or its number.
    pub owner: String,
    /// All of it, as Windows writes it down in one line (SDDL).
    pub text: String,
}

/// The text at `at`, which is freed.
///
/// # Safety
/// `at` must lead to a text with a 0 at its end that Windows allocated with
/// `LocalAlloc`, and nobody may use it after this.
unsafe fn taken(at: *mut u16) -> String {
    let mut len = 0;
    // SAFETY: it has a 0 at its end, and this goes no further.
    while unsafe { *at.add(len) } != 0 {
        len += 1;
    }
    // SAFETY: so many were just read.
    let text = narrow(unsafe { std::slice::from_raw_parts(at, len) });
    // SAFETY: the caller says so.
    unsafe { LocalFree(at.cast()) };
    text.to_string_lossy().into_owned()
}

/// Who owns something and who may do what with it, as Windows wants it.
struct Descriptor(PSECURITY_DESCRIPTOR);

impl Descriptor {
    /// The one that `sddl` is the text of.
    fn of(sddl: &str) -> io::Result<Descriptor> {
        let sddl = wide(sddl)?;
        let mut to: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: `sddl` has a 0 at its end, and Windows puts at `to` where it
        // has put the descriptor.
        check(unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &raw mut to,
                null_mut(),
            )
        })?;
        Ok(Descriptor(to))
    }
}

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: Windows allocated it for us, and nobody uses it after this.
        unsafe { LocalFree(self.0) };
    }
}

/// Makes the folder `path`, which has the rights in `sddl` from the beginning,
/// so that nobody else can put anything in it before it has.
///
/// # Errors
/// If `sddl` is not one, or the folder cannot be made or is there already.
pub fn create_dir(path: &Path, sddl: &str) -> io::Result<()> {
    let (path, rights) = (wide(path)?, Descriptor::of(sddl)?);
    let with = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: rights.0,
        bInheritHandle: 0,
    };
    // SAFETY: `path` has a 0 at its end, and `with` leads to a whole
    // descriptor.
    check(unsafe { CreateDirectoryW(path.as_ptr(), &raw const with) })
}

/// Gives the file or folder at `path` the rights in `sddl`, and none from the
/// folder it is in. If `sddl` names an owner (`O:`), it is theirs from then on.
///
/// # Errors
/// If `sddl` is not one, or this may not be done.
pub fn set_rights(path: &Path, sddl: &str) -> io::Result<()> {
    let (path, rights) = (wide(path)?, Descriptor::of(sddl)?);
    let mut what = DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION;
    let (mut owner, mut default) = (null_mut(), 0);
    // SAFETY: a whole descriptor is there, and `owner` leads into it.
    check(unsafe { GetSecurityDescriptorOwner(rights.0, &raw mut owner, &raw mut default) })?;
    if !owner.is_null() {
        what |= OWNER_SECURITY_INFORMATION;
    }
    // SAFETY: `path` has a 0 at its end and a whole descriptor is there.
    check(unsafe { SetFileSecurityW(path.as_ptr(), what, rights.0) })
}

/// What the last part of `path` is called on the disk, if that is something
/// else: with its own capitals, and whole if `path` has the short name
/// (`PROGRA~1`) that old programs use.
///
/// # Errors
/// If nothing is there.
pub fn real_name(path: &Path) -> io::Result<Option<OsString>> {
    // These would be a pattern, and no file has one in its name.
    let name = path.file_name().unwrap_or_default();
    if name.is_empty() || name.to_string_lossy().contains(['*', '?', '<', '>', '"']) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut found = WIN32_FIND_DATAW::default();
    let search = PATH.with_borrow_mut(|buf| {
        exact(path, EXACT, buf)?;
        buf.push(0);
        // SAFETY: the path has a 0 at its end, and there is room for what is
        // found.
        let search = unsafe { FindFirstFileW(buf.as_ptr(), &raw mut found) };
        if search == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        Ok(search)
    })?;
    // SAFETY: the search is open and nobody uses it after this.
    unsafe { FindClose(search) };
    let real = found.cFileName.iter().copied().take_while(|u| *u != 0);
    let same = name.encode_wide().eq(real);
    Ok((!same).then(|| narrow(&found.cFileName)))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    struct Dir(PathBuf);

    impl Dir {
        fn new(name: &str) -> Dir {
            let at = std::env::temp_dir().join(format!("wardeon-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&at);
            std::fs::create_dir_all(&at).unwrap();
            Dir(at)
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_file_is_told_from_another_and_a_change_from_none() {
        let dir = Dir::new("facts");
        let (a, b) = (dir.0.join("a"), dir.0.join("b"));
        std::fs::write(&a, "one").unwrap();
        std::fs::write(&b, "one").unwrap();
        let mut security = Security::default();
        let mut at = |p: &Path| facts_at(p, &mut security).unwrap();
        let (one, other) = (at(&a), at(&b));
        assert_eq!(one.size, 3);
        assert_eq!(one.volume, other.volume);
        assert_ne!(one.id, other.id);
        assert_eq!(at(&a), one, "nothing changed");
        assert_eq!(
            facts(&open(&a).unwrap()).unwrap(),
            one,
            "the same when open"
        );
        let now = std::time::SystemTime::now();
        let now = now
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        assert!(now.abs_diff(one.changed.unsigned_abs().into()) < 60_000_000_000);
        // It is the same file after it was renamed.
        let c = dir.0.join("c");
        std::fs::rename(&a, &c).unwrap();
        assert_eq!(at(&c).id, one.id);
        std::fs::write(&c, "four").unwrap();
        assert_eq!((at(&c).id, at(&c).size), (one.id, 4));
        let e = facts_at(&a, &mut Security::default()).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::NotFound);
        let mut of_dir = Security::default();
        assert!(facts_at(&dir.0, &mut of_dir).unwrap().attributes & 0x10 != 0);
        assert!(!of_dir.bytes().is_empty());
    }

    #[test]
    fn who_may_do_what_is_read_and_set() {
        let dir = Dir::new("rights");
        let at = dir.0.join("agent.env");
        std::fs::write(&at, "key").unwrap();
        let mut before = Security::default();
        facts_at(&at, &mut before).unwrap();
        set_rights(&at, "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;OW)").unwrap();
        let mut after = Security::default();
        facts_at(&at, &mut after).unwrap();
        assert_ne!(before.bytes(), after.bytes());
        let r = after.rights().unwrap();
        assert!(!r.owner.is_empty(), "{r:?}");
        // Wine keeps no more of it than Unix can: for the owner and others.
        assert!(
            r.text.contains(";;;SY)") && !r.text.contains(";;;WD)"),
            "{r:?}"
        );
        assert!(after.is_trusted().unwrap(), "this program made it");
        assert!(!Security::default().is_trusted().unwrap());
        let mut windows = Security::default();
        facts_at(Path::new(r"C:\Windows\explorer.exe"), &mut windows).unwrap();
        // It belongs to TrustedInstaller, but for Wine.
        let wine = Path::new(r"C:\windows\system32\winecfg.exe").exists();
        assert_eq!(windows.is_trusted().unwrap(), wine);
        assert!(set_rights(&at, "anybody").is_err());
        let made = dir.0.join("made");
        create_dir(&made, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;FA;;;OW)").unwrap();
        facts_at(&made, &mut after).unwrap();
        let text = after.rights().unwrap().text;
        assert!(
            text.contains(";;;SY)") && !text.contains(";;;WD)"),
            "{text}"
        );
        let again = create_dir(&made, "D:P").unwrap_err();
        assert_eq!(again.kind(), io::ErrorKind::AlreadyExists);
        assert!(create_dir(&dir.0.join("none"), "anybody").is_err());
        assert!(!dir.0.join("none").exists());
        assert_eq!(Security::default().rights(), None);
    }

    #[test]
    fn a_name_is_as_it_is_on_the_disk() {
        let dir = Dir::new("name");
        std::fs::write(dir.0.join("Hosts.Txt"), "").unwrap();
        let real = |name: &str| real_name(&dir.0.join(name));
        assert_eq!(real("hosts.txt").unwrap(), Some("Hosts.Txt".into()));
        assert_eq!(real("Hosts.Txt").unwrap(), None);
        let none = real("nothing").unwrap_err();
        assert_eq!(none.kind(), io::ErrorKind::NotFound);
        for odd in ["*", "h?sts.txt", "a\0b"] {
            assert!(real(odd).is_err(), "{odd:?}");
        }
    }

    /// Programs that ask for these the usual way are told that there is
    /// nothing, or get something else.
    #[test]
    fn nothing_hides_behind_its_name() {
        let dir = Dir::new("odd");
        let deep = dir.0.join("d".repeat(200)).join("e".repeat(200));
        std::fs::create_dir_all(as_it_is(&deep)).unwrap();
        for at in ["nul", "dot.", "space ", "con.txt"].map(|n| dir.0.join(n)) {
            std::fs::write(as_it_is(&at), "here").unwrap();
            let facts = facts_at(&at, &mut Security::default()).unwrap();
            assert_eq!(facts.size, 4, "{at:?}");
            assert_eq!(facts_behind(&at).unwrap(), facts);
            assert_eq!(super::facts(&open(&at).unwrap()).unwrap(), facts);
            assert_eq!(real_name(&at).unwrap(), None);
        }
        std::fs::write(as_it_is(&deep.join("f")), "here").unwrap();
        assert_eq!(facts_behind(&deep.join("f")).unwrap().size, 4);
        assert!(open(&deep).is_err(), "a folder has nothing to read");
        let _ = std::fs::remove_dir_all(as_it_is(&dir.0));
    }

    #[test]
    fn a_link_is_told_from_what_it_leads_to() {
        let dir = Dir::new("link");
        let (file, link) = (dir.0.join("file"), dir.0.join("link"));
        std::fs::write(&file, "here").unwrap();
        std::os::windows::fs::symlink_file(&file, &link).unwrap();
        // Wine only says that it makes links.
        if Path::new(r"C:\windows\system32\winecfg.exe").exists() {
            return;
        }
        let mut security = Security::default();
        assert!(!facts_at(&file, &mut security).unwrap().link);
        assert!(facts_at(&link, &mut security).unwrap().link);
        let there = facts_at(&file, &mut security).unwrap();
        assert_eq!(facts_behind(&link).unwrap(), there);
        assert_eq!(facts(&open(&link).unwrap()).unwrap(), there);
    }
}
