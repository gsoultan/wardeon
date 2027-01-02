// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Who is signed in to this computer.

use std::io;
use std::time::Duration;

use windows_sys::Win32::System::RemoteDesktop::{
    ProcessIdToSessionId, WTS_CURRENT_SERVER_HANDLE, WTSLogoffSession,
};

use crate::account::Sid;
use crate::check;
use crate::process::{self, Process};

/// The one of services, to which nobody signs in.
const SERVICES: u32 = 0;
/// How often is looked whether there is more.
const ROUNDS: u32 = 5;

/// Ends everything that runs for the account `who`, and signs it out where it
/// is signed in, at the screen or from afar. Says how many programs that
/// were. None that Windows cannot do without is touched.
///
/// # Errors
/// If it cannot be seen what runs, or something does not end.
pub fn sign_out(who: &Sid) -> io::Result<usize> {
    let (mut count, mut signed) = (0, Vec::new());
    let (mut result, mut told) = (Ok(()), Ok(()));
    // One may start another while this goes on.
    for _ in 0..ROUNDS {
        let mut all = Vec::new();
        process::all(|p| {
            let is = Process::open(p.pid).and_then(|i| i.owner());
            if is.is_ok_and(|i| i == *who) {
                all.push(p.pid);
            }
            true
        })?;
        result = Ok(());
        let mut ended = false;
        for pid in all {
            // Its number stays its own from here on.
            let Ok(it) = Process::to_end(pid) else {
                result = Err(io::ErrorKind::PermissionDenied.into());
                continue;
            };
            if !it.owner().is_ok_and(|i| i == *who) || it.is_critical().unwrap_or(false) {
                continue;
            }
            let mut session = SERVICES;
            // SAFETY: a call with a number, and `session` is ours to write to.
            let known = check(unsafe { ProcessIdToSessionId(pid, &raw mut session) }).is_ok();
            if known && session != SERVICES && !signed.contains(&session) {
                signed.push(session);
                // SAFETY: a call with numbers. It does not wait for the end.
                let off = unsafe { WTSLogoffSession(WTS_CURRENT_SERVER_HANDLE, session, 0) };
                told = told.and(check(off));
            }
            match it.end(Duration::from_secs(1)) {
                Ok(_) => {
                    ended = true;
                    count += 1;
                }
                Err(e) => result = Err(e),
            }
        }
        if !ended {
            break;
        }
    }
    told.and(result).map(|()| count)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn nobody_is_signed_in_as_an_account_that_is_not_there() {
        let nobody: Sid = "S-1-5-21-1-2-3-4".parse().unwrap();
        assert_eq!(sign_out(&nobody).unwrap(), 0);
    }
}
