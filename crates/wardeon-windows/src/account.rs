// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The accounts and groups of this computer, and the numbers Windows knows
//! everybody by.

use std::fmt;
use std::io;
use std::ptr::{null, null_mut};
use std::str::FromStr;

use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, HANDLE};
use windows_sys::Win32::NetworkManagement::NetManagement::{
    FILTER_NORMAL_ACCOUNT, LOCALGROUP_INFO_0, LOCALGROUP_MEMBERS_INFO_0, MAX_PREFERRED_LENGTH,
    NetApiBufferFree, NetLocalGroupEnum, NetLocalGroupGetMembers, NetUserEnum, NetUserModalsGet,
    NetUserSetInfo, USER_INFO_20, USER_INFO_1008, USER_MODALS_INFO_0, USER_MODALS_INFO_2,
    USER_MODALS_INFO_3,
};
use windows_sys::Win32::Security::{
    CopySid, GetLengthSid, GetTokenInformation, IsValidSid, LookupAccountSidW, PSID, TOKEN_QUERY,
    TOKEN_USER, TokenUser,
};
use windows_sys::Win32::System::Threading::OpenProcessToken;

use crate::wide::{narrow, narrow_at, wide};
use crate::{Owned, check};

/// The words in the longest number there is.
const WORDS: usize = 17;

/// The number of an account or a group, such as `S-1-5-18`, which is the
/// system itself.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Sid([u32; WORDS]);

impl Sid {
    /// The group of those who administer this computer.
    pub const ADMINISTRATORS: Sid = {
        let mut words = [0; WORDS];
        // Its version, how many parts it has, and who gave it: 5.
        words[0] = u32::from_le_bytes([1, 2, 0, 0]);
        words[1] = u32::from_le_bytes([0, 0, 0, 5]);
        (words[2], words[3]) = (32, 544);
        Sid(words)
    };

    /// The one at `sid`.
    ///
    /// # Safety
    /// It is null or leads to a whole one.
    pub(crate) unsafe fn at(sid: PSID) -> Option<Sid> {
        let mut words = [0; WORDS];
        let room = u32::try_from(size_of_val(&words)).unwrap_or(0);
        // SAFETY: it leads to a whole one, and `words` has as much room as is
        // said.
        let copied = !sid.is_null()
            && unsafe {
                IsValidSid(sid) != 0
                    && GetLengthSid(sid) <= room
                    && CopySid(room, words.as_mut_ptr().cast(), sid) != 0
            };
        copied.then_some(Sid(words))
    }

    fn start(&self) -> ([u8; 4], [u8; 4]) {
        let [a, b, ..] = self.0;
        (a.to_le_bytes(), b.to_le_bytes())
    }

    /// Its parts after the one who gave it.
    fn parts(&self) -> &[u32] {
        let ([_, count, ..], _) = self.start();
        self.0.get(2..2 + usize::from(count)).unwrap_or_default()
    }

    /// Whether it is that of somebody `of` gave it to, as a computer does to
    /// its accounts.
    #[must_use]
    pub fn is_below(&self, of: &Sid) -> bool {
        let same = self.start().1 == of.start().1;
        let (own, all) = (self.parts(), of.parts());
        same && own.len() == all.len() + 1 && own.starts_with(all)
    }

    /// The one with `number` after it.
    #[must_use]
    pub fn with(mut self, number: u32) -> Option<Sid> {
        let count = self.parts().len();
        *self.0.get_mut(2 + count)? = number;
        let first = self.0.first_mut()?;
        let [version, _, a, b] = first.to_le_bytes();
        *first = u32::from_le_bytes([version, u8::try_from(count + 1).ok()?, a, b]);
        Some(self)
    }

    /// Who it is: the computer or domain, which may be empty, and the name.
    /// Windows asks a server of the domain if it is not from this computer, so
    /// that can take long.
    #[must_use]
    pub fn name(&self) -> Option<(String, String)> {
        // SAFETY: it is a whole one.
        unsafe { name(self.0.as_ptr().cast_mut().cast()) }
    }
}

impl fmt::Display for Sid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ([version, _, a, b], [c, d, e, g]) = self.start();
        let by = u64::from_be_bytes([0, 0, a, b, c, d, e, g]);
        write!(f, "S-{version}-{by}")?;
        self.parts().iter().try_for_each(|p| write!(f, "-{p}"))
    }
}

impl FromStr for Sid {
    type Err = ();

    fn from_str(text: &str) -> Result<Sid, ()> {
        let parts = text.strip_prefix("S-1-").ok_or(())?;
        let mut parts = parts.split('-').map(|p| p.parse::<u64>().map_err(drop));
        let by = parts.next().ok_or(())??;
        let [0, 0, a, b, c, d, e, g] = by.to_be_bytes() else {
            return Err(());
        };
        let mut words = [0; WORDS];
        (words[0], words[1]) = (
            u32::from_le_bytes([1, 0, a, b]),
            u32::from_le_bytes([c, d, e, g]),
        );
        parts.try_fold(Sid(words), |sid, part| {
            sid.with(u32::try_from(part?).map_err(drop)?).ok_or(())
        })
    }
}

impl fmt::Debug for Sid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// As [`Sid::name`].
///
/// # Safety
/// `sid` leads to a whole one.
pub(crate) unsafe fn name(sid: PSID) -> Option<(String, String)> {
    // There are no longer names than these.
    let (mut name, mut domain) = ([0u16; 257], [0u16; 257]);
    let (mut a, mut b, mut kind) = (257, 257, 0);
    // SAFETY: `sid` leads to a whole one, and both buffers have as much room
    // as is said.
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
    let [domain, name] = [domain, name].map(|b| narrow(&b).to_string_lossy().into_owned());
    Some((domain, name))
}

/// Whose the program `process` is.
///
/// # Safety
/// The handle is open, and may be asked.
pub(crate) unsafe fn owner(process: HANDLE) -> io::Result<Sid> {
    let mut token = null_mut();
    // SAFETY: the process is open, and Windows puts a handle at `token`,
    // which is ours.
    check(unsafe { OpenProcessToken(process, TOKEN_QUERY, &raw mut token) })?;
    let token = Owned(token);
    // Room for the structure and the longest name (68 bytes) it leads to.
    let mut user = [TOKEN_USER::default(); 8];
    let mut needed = 0;
    // SAFETY: the token is open, and there is as much room as is said.
    check(unsafe {
        GetTokenInformation(
            token.0,
            TokenUser,
            user.as_mut_ptr().cast(),
            u32::try_from(size_of_val(&user)).unwrap_or(0),
            &raw mut needed,
        )
    })?;
    // SAFETY: it leads to a whole one in `user`, which is still there.
    let sid = user.first().and_then(|u| unsafe { Sid::at(u.User.Sid) });
    sid.ok_or_else(|| io::ErrorKind::InvalidData.into())
}

/// What Windows gave, which it wants back.
struct Given<T> {
    at: *mut T,
    len: usize,
}

impl<T> Given<T> {
    /// # Safety
    /// `at` is null, or Windows put `len` of these there for the caller to
    /// keep.
    unsafe fn new(at: *mut u8, len: u32) -> Given<T> {
        let len = if at.is_null() { 0 } else { len as usize };
        Given { at: at.cast(), len }
    }

    fn all(&self) -> &[T] {
        if self.len == 0 {
            return &[];
        }
        // SAFETY: so many are there, at an address made for them, until this
        // is dropped.
        unsafe { std::slice::from_raw_parts(self.at, self.len) }
    }
}

impl<T> Drop for Given<T> {
    fn drop(&mut self) {
        if !self.at.is_null() {
            // SAFETY: it is ours to give back, and nobody uses it after this.
            unsafe { NetApiBufferFree(self.at.cast()) };
        }
    }
}

fn worked(code: u32) -> io::Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code.cast_signed()))
    }
}

/// Has `call` give all there is, in as many pieces as Windows makes of it, and
/// gives each piece to `each`, until that says no.
fn pieces<T>(
    mut call: impl FnMut(*mut *mut u8, *mut u32, *mut u32) -> u32,
    mut each: impl FnMut(&[T]) -> bool,
) -> io::Result<()> {
    loop {
        let (mut at, mut read, mut total) = (null_mut(), 0, 0);
        let code = call(&raw mut at, &raw mut read, &raw mut total);
        // SAFETY: Windows put there what it says, or nothing.
        let given = unsafe { Given::<T>::new(at, read) };
        let more = code == ERROR_MORE_DATA;
        if !more {
            worked(code)?;
        }
        // One that is never done would have this go on for good.
        if !each(given.all()) || !more || read == 0 {
            return Ok(());
        }
    }
}

/// An account of this computer.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Account {
    /// What it signs in with.
    pub name: String,
    /// The name of whoever that is.
    pub full_name: String,
    /// The last part of its number, which the computer gave it.
    pub number: u32,
    /// What holds for it, as `UF_ACCOUNTDISABLE`.
    pub flags: u32,
}

/// It cannot sign in.
pub const DISABLED: u32 = 0x2;
/// It may have no password.
pub const MAY_HAVE_NO_PASSWORD: u32 = 0x20;

/// Gives `each` account of this computer, until it says no. On a domain
/// controller those are all of the domain.
///
/// # Errors
/// If they cannot be read. Some may have been given before that.
pub fn accounts(mut each: impl FnMut(Account) -> bool) -> io::Result<()> {
    let mut from = 0;
    pieces(
        |at, read, total| {
            // SAFETY: each of these is ours to write to.
            unsafe {
                NetUserEnum(
                    null(),
                    20,
                    FILTER_NORMAL_ACCOUNT,
                    at,
                    MAX_PREFERRED_LENGTH,
                    read,
                    total,
                    &raw mut from,
                )
            }
        },
        |some: &[USER_INFO_20]| {
            some.iter().all(|u| {
                // SAFETY: both lead to texts that came with it.
                let (name, full_name) =
                    unsafe { (narrow_at(u.usri20_name), narrow_at(u.usri20_full_name)) };
                each(Account {
                    name,
                    full_name,
                    number: u.usri20_user_id,
                    flags: u.usri20_flags,
                })
            })
        },
    )
}

/// Has `flags` hold for the account `name` of this computer.
///
/// # Errors
/// If there is none, or whoever runs this may not change it.
pub fn set_flags(name: &str, flags: u32) -> io::Result<()> {
    let name = wide(name)?;
    let info = USER_INFO_1008 {
        usri1008_flags: flags,
    };
    // SAFETY: the name has a 0 at its end, and there is one of what belongs
    // to this level.
    worked(unsafe {
        NetUserSetInfo(
            null(),
            name.as_ptr(),
            1008,
            (&raw const info).cast(),
            null_mut(),
        )
    })
}

/// What holds for all accounts, in the structure of `level`, of which there is
/// one.
///
/// # Safety
/// `T` is that structure.
unsafe fn modals<T>(level: u32) -> io::Result<Given<T>> {
    let mut at = null_mut();
    // SAFETY: `at` is ours to write to.
    worked(unsafe { NetUserModalsGet(null(), level, &raw mut at) })?;
    // SAFETY: Windows put one there, for us to keep.
    Ok(unsafe { Given::new(at, 1) })
}

/// The number of this computer, with which those of its accounts begin.
///
/// # Errors
/// If Windows does not say.
pub fn computer() -> io::Result<Sid> {
    // SAFETY: it is the one of this level.
    let given = unsafe { modals::<USER_MODALS_INFO_2>(2) }?;
    let sid = given
        .all()
        .first()
        // SAFETY: it leads to a whole one that came with it.
        .and_then(|m| unsafe { Sid::at(m.usrmod2_domain_id) });
    sid.ok_or_else(|| io::ErrorKind::InvalidData.into())
}

/// What is asked of a password, and what happens to who guesses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rules {
    /// How long a new password has to be.
    pub length: u32,
    /// After how many wrong ones an account is locked. 0 is never.
    pub wrong: u32,
    /// For how many seconds. `None` is until somebody unlocks it.
    pub locked: Option<u32>,
}

/// What holds for the accounts of this computer, or on a domain controller for
/// those of the domain.
///
/// # Errors
/// If Windows does not say.
pub fn rules() -> io::Result<Rules> {
    // SAFETY: each is the one of its level.
    let (a, b) = unsafe {
        (
            modals::<USER_MODALS_INFO_0>(0)?,
            modals::<USER_MODALS_INFO_3>(3)?,
        )
    };
    let (Some(password), Some(lockout)) = (a.all().first(), b.all().first()) else {
        return Err(io::ErrorKind::InvalidData.into());
    };
    let forever = lockout.usrmod3_lockout_duration == u32::MAX;
    Ok(Rules {
        length: password.usrmod0_min_passwd_len,
        wrong: lockout.usrmod3_lockout_threshold,
        locked: (!forever).then_some(lockout.usrmod3_lockout_duration),
    })
}

/// Gives `each` the name of every group of this computer, until it says no.
///
/// # Errors
/// As [`accounts`].
pub fn groups(mut each: impl FnMut(String) -> bool) -> io::Result<()> {
    let mut from = 0;
    pieces(
        |at, read, total| {
            // SAFETY: each of these is ours to write to.
            unsafe {
                NetLocalGroupEnum(
                    null(),
                    0,
                    at,
                    MAX_PREFERRED_LENGTH,
                    read,
                    total,
                    &raw mut from,
                )
            }
        },
        |some: &[LOCALGROUP_INFO_0]| {
            // SAFETY: each leads to a text that came with it.
            some.iter()
                .all(|g| each(unsafe { narrow_at(g.lgrpi0_name) }))
        },
    )
}

/// Gives `each` of those that are in the group of this computer called
/// `name`, until it says no.
///
/// # Errors
/// As [`accounts`], and if there is no such group.
pub fn members(name: &str, mut each: impl FnMut(Sid) -> bool) -> io::Result<()> {
    let (name, mut from) = (wide(name)?, 0);
    pieces(
        |at, read, total| {
            // SAFETY: the name has a 0 at its end, and the rest is ours to
            // write to.
            unsafe {
                NetLocalGroupGetMembers(
                    null(),
                    name.as_ptr(),
                    0,
                    at,
                    MAX_PREFERRED_LENGTH,
                    read,
                    total,
                    &raw mut from,
                )
            }
        },
        |some: &[LOCALGROUP_MEMBERS_INFO_0]| {
            some.iter()
                // SAFETY: each leads to a whole one that came with it.
                .filter_map(|m| unsafe { Sid::at(m.lgrmi0_sid) })
                .all(&mut each)
        },
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::process::Process;

    #[test]
    fn a_number_is_written_as_windows_does() {
        let sid = Sid::ADMINISTRATORS;
        assert_eq!(sid.to_string(), "S-1-5-32-544");
        let one = sid.with(7).unwrap();
        assert_eq!(one.to_string(), "S-1-5-32-544-7");
        assert!(one.is_below(&sid) && !sid.is_below(&one) && !sid.is_below(&sid));
        assert!(!one.with(8).unwrap().is_below(&sid));
        let mut long = sid;
        while let Some(more) = long.with(1) {
            long = more;
        }
        assert_eq!(long.parts().len(), 15);
        assert!(long.to_string().ends_with("-1-1"));
        for it in [sid, one, long] {
            assert_eq!(it.to_string().parse(), Ok(it));
        }
        let more = format!("{long}-1");
        for none in ["", "S-1-", "S-1-x", "S-1-5-4294967296", "S-2-5-18", &more] {
            assert_eq!(none.parse::<Sid>(), Err(()), "{none}");
        }
    }

    #[test]
    fn whoever_runs_this_is_somebody() {
        let me = Process::open(std::process::id()).unwrap();
        let sid = me.owner().unwrap();
        assert!(sid.to_string().starts_with("S-1-5-"), "{sid}");
        let (_, name) = sid.name().unwrap();
        assert!(!name.is_empty());
        assert_eq!(Sid::ADMINISTRATORS.with(1).unwrap().name(), None);
    }

    #[test]
    fn a_computer_has_accounts_and_groups() {
        if crate::eventlog::is_wine() {
            return;
        }
        let computer = computer().unwrap();
        // No password of Windows is longer than that, and nobody locks an
        // account after more wrong ones.
        let rules = rules().unwrap();
        assert!(rules.length <= 128 && rules.wrong <= 999, "{rules:?}");
        let mut all = Vec::new();
        accounts(|a| {
            all.push(a);
            true
        })
        .unwrap();
        // The one Windows makes, whatever somebody called it since.
        let first = all.iter().find(|a| a.number == 500).unwrap();
        let sid = computer.with(500).unwrap();
        assert_eq!(sid.name().unwrap().1, first.name);
        let (_, administrators) = Sid::ADMINISTRATORS.name().unwrap();
        let mut names = Vec::new();
        groups(|g| {
            names.push(g);
            true
        })
        .unwrap();
        assert!(names.contains(&administrators), "{names:?}");
        let mut in_it = Vec::new();
        members(&administrators, |m| {
            in_it.push(m);
            true
        })
        .unwrap();
        assert!(in_it.contains(&sid), "{in_it:?}");
        let mut given = 0;
        accounts(|_| {
            given += 1;
            false
        })
        .unwrap();
        assert_eq!(given, 1);
        assert!(members("no such group", |_| true).is_err());
        assert!(members("a\0b", |_| true).is_err());
    }
}
