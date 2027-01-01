// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What comes between a right password and a session: the second factor.
//!
//! A right password begins no session. It begins a [`Half`], in a table of
//! its own that nothing else looks in, so no mistake elsewhere can take
//! somebody who is half in for somebody who is in. The half is good for
//! giving a code, or for setting up a factor where the account has none, and
//! the session that follows has another secret.
//!
//! Codes are few enough to be guessed, so wrong ones make the account wait,
//! whatever address they come from. Only somebody who has its password can
//! make it wait.

use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use kinetio_http::Request;
use kinetio_http::grpc::Status;

use super::{Access, FORGET, Live, Who, cookie, count_try, subnet, too_many};
use crate::accounts::{Account, Book, Failed};
use crate::factor::{Factor, Right, Secret};
use crate::secret::{Digest, Password, digest, token};
use crate::state;

/// How long somebody has for the second step: enough to install an app.
pub const HALF_AGE: Duration = Duration::from_secs(600);
/// Half sign-ins at once: of one account, and of all.
const MAX_HALVES_EACH: usize = 5;
const MAX_HALVES: usize = 200;

/// Somebody who has given their password.
pub(super) struct Half {
    account: String,
    /// The account's password and factor then. With others now it is over.
    password: Password,
    factor: Option<Secret>,
    began: Instant,
}

/// How somebody who has given their password goes on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Next {
    /// By giving a code.
    Code,
    /// By setting up a second factor.
    SetUp,
}

/// Who is calling, if they have given their password.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Begun {
    /// Someone who still has to do this.
    Half(String, Next),
    /// Someone signed in.
    In(Who),
}

/// Why somebody is not let further.
#[derive(Debug)]
pub enum No {
    /// They have not given their password, or too long ago.
    Late,
    /// The password they gave again is wrong.
    Password,
    /// The code is wrong.
    Code,
    /// The code is right, and was used before.
    Used,
    /// They have to wait, and are told for how long.
    Wait(Status),
    /// It makes no sense, or the file could not be written.
    Failed(Failed),
}

impl No {
    fn asked(why: &str) -> No {
        No::Failed(Failed::Asked(why.to_owned()))
    }
}

impl From<io::Error> for No {
    fn from(e: io::Error) -> No {
        No::Failed(Failed::File(e))
    }
}

/// Someone who is in now.
pub struct In {
    pub who: Who,
    /// The secret of their new session.
    pub secret: String,
    /// They used a recovery code.
    pub recovery: bool,
}

/// A second factor that was set.
pub struct Set {
    pub who: Who,
    /// The secret of a new session, for somebody who was half in.
    pub secret: Option<String>,
    pub recovery_codes: Vec<String>,
}

/// What somebody who is signed in gives again before they change how they
/// sign in, because a browser that was left open is not enough for that.
#[derive(Clone, Copy)]
pub struct Again<'a> {
    pub password: &'a str,
    pub code: &'a str,
}

impl Half {
    fn of(a: &Account) -> Half {
        Half {
            account: a.name.clone(),
            password: a.password.clone(),
            factor: a.factor.as_ref().map(|f| f.secret),
            began: Instant::now(),
        }
    }

    /// Whether it is in time, and nothing it was begun with has changed.
    pub(super) fn stands(&self, book: &Book) -> bool {
        self.began.elapsed() < HALF_AGE
            && book.account(&self.account).is_some_and(|a| {
                (&a.password, a.factor.as_ref().map(|f| f.secret)) == (&self.password, self.factor)
            })
    }
}

impl Access {
    /// Who has given their password with this request, or is signed in.
    pub fn begun(&self, req: &Request<'_>) -> Option<Begun> {
        let secret = cookie(req)?;
        if let Some(who) = self.whose(secret) {
            return Some(Begun::In(who));
        }
        let mut live = self.live();
        let a = live.half(&digest(secret))?;
        let next = a.factor.as_ref().map_or(Next::SetUp, |_| Next::Code);
        Some(Begun::Half(a.name, next))
    }

    /// Begins the half of a sign-in of `account` and gives its secret.
    pub(super) fn begin_half(&self, account: &Account) -> io::Result<String> {
        let secret = token("")?;
        let mut live = self.raw();
        live.halves.retain(|_, h| h.began.elapsed() < HALF_AGE);
        for (most, mine) in [(MAX_HALVES_EACH, true), (MAX_HALVES, false)] {
            let of = |h: &Half| !mine || h.account == account.name;
            let those = || live.halves.iter().filter(|(_, h)| of(h));
            if those().count() >= most
                && let Some(id) = those().min_by_key(|(_, h)| h.began).map(|(id, _)| *id)
            {
                live.halves.remove(&id);
            }
        }
        live.halves.insert(digest(&secret), Half::of(account));
        Ok(secret)
    }

    /// The second step of the sign-in with this secret: `code` is the app's
    /// or a recovery code. Waits for the disk.
    ///
    /// # Errors
    /// See [`No`].
    pub fn confirm(&self, from: Option<IpAddr>, secret: &str, code: &str) -> Result<In, No> {
        let id = digest(secret);
        let account = self.live().half(&id).ok_or(No::Late)?;
        if account.factor.is_none() {
            return Err(No::asked("set up a second factor first"));
        }
        let recovery = self.code(&account.name, code)?;
        let account = {
            let mut live = self.live();
            // Once more, for the code that is gone now, and because of two
            // calls at once only one may go on.
            let a = live.half(&id).ok_or(No::Late)?;
            live.halves.remove(&id);
            live.well_done(from);
            a
        };
        Ok(In {
            who: Who::of(&account),
            secret: self.begin(&account)?,
            recovery,
        })
    }

    /// Checks a code of the account `name` and uses it up. Says whether it
    /// was a recovery code.
    fn code(&self, name: &str, text: &str) -> Result<bool, No> {
        let right = {
            let live = &mut *self.live();
            let now = Instant::now();
            live.wrong
                .retain(|_, t| now.saturating_duration_since(t.last) < FORGET);
            // It counts as wrong until it is known to be right, so many at
            // once count as many.
            count_try(&mut live.wrong, name.to_owned(), now)
                .map_err(|left| No::Wait(too_many("wrong codes for this account", left)))?;
            let factor = live.book.account(name).and_then(|a| a.factor.as_ref());
            let right = factor.and_then(|f| f.check(text, seconds()));
            let right = right.ok_or(No::Code)?;
            if let Right::App(step) = right {
                if live.used.get(name).is_some_and(|u| *u >= step) {
                    return Err(No::Used);
                }
                live.used.insert(name.to_owned(), step);
            }
            right
        };
        if let Right::Recovery(code) = right {
            self.change(|b| b.use_recovery(name, &code))
                .map_err(|e| match e {
                    // By somebody who was a moment faster.
                    Failed::Asked(_) => No::Used,
                    e @ Failed::File(_) => No::Failed(e),
                })?;
        }
        self.raw().wrong.remove(name);
        Ok(matches!(right, Right::Recovery(_)))
    }

    /// Gives an account the second factor with the secret `new`, of which
    /// `code` is a code: the first one, for somebody who is half in, or
    /// another one, for somebody who is in and proves it `again`. `secret` is
    /// that of the caller's cookie. Waits for the disk.
    ///
    /// # Errors
    /// See [`No`].
    pub fn set_factor(
        self: &Arc<Self>,
        from: Option<IpAddr>,
        secret: &str,
        (new, code): (Secret, &str),
        again: Again<'_>,
    ) -> Result<Set, No> {
        let (factor, recovery_codes) = Factor::new(new)?;
        let Some(Right::App(step)) = factor.check(code, seconds()) else {
            return Err(No::asked(
                "this is not the code the app shows for the new second factor; if it is, the \
                 clock of the phone or of the hub's host is wrong",
            ));
        };
        let id = digest(secret);
        let half = self.live().half(&id);
        let (name, now) = match &half {
            Some(a) if a.factor.is_some() => {
                return Err(No::asked("this account has a second factor; give its code"));
            }
            Some(a) => (a.name.clone(), None),
            None => {
                let who = self.whose(secret).ok_or(No::Late)?;
                let now = self.prove(from, &who, again)?;
                (who.name, Some(now))
            }
        };
        self.store
            .change(|b| b.set_factor(&name, now, factor))
            .map_err(No::Failed)?;
        let account = {
            let mut live = self.raw();
            // It has been seen, so it is not good for signing in.
            live.used.insert(name.clone(), step);
            // Before the file is read again, which ends every session that
            // has the old factor. A call in between may do that first, and
            // then whoever changed it signs in once more.
            if let Some(s) = live.sessions.get_mut(&id) {
                s.factor = new;
            }
            live.halves.remove(&id);
            live.well_done(from);
            self.look(&mut live);
            live.book.account(&name).cloned().ok_or(No::Late)?
        };
        Ok(Set {
            who: Who::of(&account),
            secret: half.map(|_| self.begin(&account)).transpose()?,
            recovery_codes,
        })
    }

    /// Gives the account of the session with this secret new recovery
    /// codes. Waits for the disk.
    ///
    /// # Errors
    /// See [`No`].
    pub fn new_recovery_codes(
        self: &Arc<Self>,
        from: Option<IpAddr>,
        secret: &str,
        again: Again<'_>,
    ) -> Result<Vec<String>, No> {
        let who = self.whose(secret).ok_or(No::Late)?;
        let now = self.prove(from, &who, again)?;
        let (factor, codes) = Factor::new(now)?;
        self.change(|b| b.set_factor(&who.name, Some(now), factor))
            .map_err(No::Failed)?;
        self.raw().well_done(from);
        Ok(codes)
    }

    /// Checks that `who` could sign in at this moment, and gives the secret
    /// of their factor.
    fn prove(
        self: &Arc<Self>,
        from: Option<IpAddr>,
        who: &Who,
        again: Again<'_>,
    ) -> Result<Secret, No> {
        let attempt = self.admit(from).map_err(No::Wait)?;
        if !self.is_password(&attempt, &who.name, again.password) {
            return Err(No::Password);
        }
        self.code(&who.name, again.code)?;
        let live = self.live();
        let factor = live.book.account(&who.name).and_then(|a| a.factor.as_ref());
        factor.map(|f| f.secret).ok_or(No::Late)
    }
}

impl Live {
    /// The account that is half in with this id.
    fn half(&mut self, id: &Digest) -> Option<Account> {
        let h = self.halves.get(id)?;
        if h.stands(&self.book) {
            return self.book.account(&h.account).cloned();
        }
        self.halves.remove(id);
        None
    }

    /// Whoever signs in from here is somebody it knows.
    pub(super) fn well_done(&mut self, from: Option<IpAddr>) {
        if let Some(from) = from {
            self.tries.remove(&subnet(from));
        }
    }
}

impl Who {
    pub(super) fn of(a: &Account) -> Who {
        Who {
            name: a.name.clone(),
            role: a.role,
            recovery_codes: a.factor.as_ref().map_or(0, |f| f.recovery.len()),
        }
    }
}

fn seconds() -> i64 {
    state::now() / 1_000_000_000
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::super::FREE_TRIES;
    use super::*;
    use crate::accounts::{Role, Store};
    use crate::factor::code_at;
    use crate::testing::{Dir, PASSWORD, RECOVERY, SECRET, code, people};

    const NEW: Secret = *b"another of 20 bytes.";
    const NONE: Again<'_> = Again {
        password: "",
        code: "",
    };

    fn at() -> Option<IpAddr> {
        Some(IpAddr::from([203, 0, 113, 9]))
    }

    fn hub() -> (Dir, Arc<Access>) {
        let dir = Dir::new();
        people(dir.path());
        let access = Arc::new(Access::open(dir.path()).unwrap());
        (dir, access)
    }

    /// The secret of a half sign-in.
    fn half(access: &Arc<Access>, name: &str) -> String {
        let attempt = access.admit(None).unwrap();
        access.sign_in(&attempt, name, PASSWORD).unwrap().unwrap().1
    }

    fn is_half(access: &Access, secret: &str) -> bool {
        access.live().half(&digest(secret)).is_some()
    }

    fn factor_of(access: &Access, name: &str) -> Factor {
        let live = access.live();
        live.book.account(name).unwrap().factor.clone().unwrap()
    }

    #[test]
    fn a_password_lets_nobody_in_until_there_is_a_code() {
        let (_dir, access) = hub();
        let first = half(&access, "gembit");
        assert_eq!(access.whose(&first), None);
        assert!(is_half(&access, &first));
        assert!(matches!(access.confirm(at(), &first, ""), Err(No::Code)));
        // A code of somebody who has not given a password.
        let stranger = access.confirm(at(), "0123", &code(false));
        assert!(matches!(stranger, Err(No::Late)));

        let done = access.confirm(at(), &first, &code(false)).unwrap();
        assert_eq!((&*done.who.name, done.who.role), ("gembit", Role::Admin));
        assert_eq!((done.recovery, done.who.recovery_codes), (false, 1));
        assert_eq!(access.whose(&done.secret), Some(done.who));
        // The secret that somebody may have put in the browser before is
        // worth nothing now.
        assert_ne!(done.secret, first);
        assert_eq!(access.whose(&first), None);
        assert!(!is_half(&access, &first));
        let again = access.confirm(at(), &first, &code(true));
        assert!(matches!(again, Err(No::Late)));
        assert!(!access.live().used.contains_key("eve"));
    }

    #[test]
    fn a_code_is_good_once() {
        let (_dir, access) = hub();
        let mine = half(&access, "gembit");
        // Somebody who looked over a shoulder and has the password too.
        let theirs = half(&access, "gembit");
        let shown = code(false);
        access.confirm(None, &mine, &shown).unwrap();
        let e = access.confirm(None, &theirs, &shown);
        assert!(matches!(e, Err(No::Used)));
        // Nor is one from before it.
        let before = code_at(&SECRET, seconds() - 30);
        assert!(access.confirm(None, &theirs, &before).is_err());
        access.confirm(None, &theirs, &code(true)).unwrap();
        // Each account has its own.
        let eve = half(&access, "eve");
        access.confirm(None, &eve, &shown).unwrap();
    }

    #[test]
    fn a_recovery_code_signs_in_once_and_is_gone_from_the_file() {
        let (dir, access) = hub();
        let [one, two] = [half(&access, "gembit"), half(&access, "gembit")];
        let done = access.confirm(None, &one, RECOVERY).unwrap();
        assert_eq!((done.recovery, done.who.recovery_codes), (true, 0));
        let kept = Store::new(dir.path()).read().unwrap();
        let of = |n| kept.account(n).unwrap().factor.clone().unwrap();
        assert_eq!(
            (of("gembit").recovery.len(), of("eve").recovery.len()),
            (0, 1)
        );
        assert!(matches!(
            access.confirm(None, &two, RECOVERY),
            Err(No::Code)
        ));
        // It is the session's still, and not a new second factor.
        assert!(access.whose(&done.secret).is_some());
    }

    #[test]
    fn wrong_codes_make_the_account_wait_wherever_they_come_from() {
        let (_dir, access) = hub();
        let theirs = half(&access, "gembit");
        let from = |n: u8| Some(IpAddr::from([198, 51, 100, n]));
        for n in 0..5 {
            let e = access.confirm(from(n), &theirs, "000000");
            assert!(matches!(e, Err(No::Code)), "{n}");
        }
        let mine = half(&access, "gembit");
        let e = access.confirm(at(), &mine, &code(false));
        assert!(matches!(e, Err(No::Wait(e)) if e.message().contains("codes for this account")));
        // Nobody else does.
        let eve = half(&access, "eve");
        access.confirm(at(), &eve, &code(false)).unwrap();
        // Another password ends what the guesser had, and the wait.
        let password = Password::new("quite another password").unwrap();
        access
            .change(|b| b.set_password("gembit", password))
            .unwrap();
        assert!(!is_half(&access, &theirs) && !is_half(&access, &mine));
        assert!(access.raw().wrong.is_empty());
    }

    #[test]
    fn a_right_code_forgets_the_wrong_ones() {
        let (_dir, access) = hub();
        for next in [false, true] {
            let secret = half(&access, "gembit");
            for _ in 1..FREE_TRIES {
                assert!(access.confirm(None, &secret, "000000").is_err());
            }
            access.confirm(None, &secret, &code(next)).unwrap();
            assert!(access.raw().wrong.is_empty());
        }
    }

    #[test]
    fn an_address_is_only_forgiven_when_somebody_is_in() {
        let (_dir, access) = hub();
        for next in [false, true] {
            let mut last = String::new();
            for _ in 0..FREE_TRIES {
                let a = access.admit(at()).unwrap();
                last = access.sign_in(&a, "eve", PASSWORD).unwrap().unwrap().1;
            }
            // A right password alone does not count as one.
            assert!(access.admit(at()).is_err());
            access.confirm(at(), &last, &code(next)).unwrap();
        }
        access.admit(at()).unwrap();
    }

    #[test]
    fn half_a_sign_in_is_over_after_ten_minutes_and_with_what_it_was_begun_with() {
        let (_dir, access) = hub();
        let old = half(&access, "gembit");
        let id = digest(&old);
        let mut live = access.raw();
        let h = live.halves.get_mut(&id).unwrap();
        h.began = h.began.checked_sub(HALF_AGE).unwrap();
        drop(live);
        assert!(matches!(
            access.confirm(None, &old, &code(false)),
            Err(No::Late)
        ));
        assert!(access.raw().halves.is_empty());

        // The factor was changed while somebody was between the two steps.
        let between = half(&access, "gembit");
        let (new, _) = Factor::new(NEW).unwrap();
        access
            .change(|b| b.set_factor("gembit", Some(SECRET), new))
            .unwrap();
        assert!(!is_half(&access, &between));
        let gone = half(&access, "eve");
        access.change(|b| b.remove_account("eve")).unwrap();
        assert!(!is_half(&access, &gone));
    }

    #[test]
    fn so_many_are_half_in_at_once_and_the_newest_are_kept() {
        let (_dir, access) = hub();
        let eve = half(&access, "eve");
        let first = half(&access, "gembit");
        for _ in 0..MAX_HALVES_EACH {
            half(&access, "gembit");
        }
        assert_eq!(access.raw().halves.len(), MAX_HALVES_EACH + 1);
        assert!(is_half(&access, &eve) && !is_half(&access, &first));
        let a = access.live().book.account("eve").cloned().unwrap();
        for i in 0..MAX_HALVES + 5 {
            let name = format!("n{i}");
            access.begin_half(&Account { name, ..a.clone() }).unwrap();
        }
        assert_eq!(access.raw().halves.len(), MAX_HALVES);
    }

    #[test]
    fn an_account_without_a_factor_must_set_one_up() {
        let (dir, access) = hub();
        access.change(|b| b.forget_factor("eve")).unwrap();
        let attempt = access.admit(at()).unwrap();
        let (next, eve) = access.sign_in(&attempt, "eve", PASSWORD).unwrap().unwrap();
        assert_eq!(next, Next::SetUp);
        assert!(access.confirm(at(), &eve, &code(false)).is_err());
        let shown = code_at(&NEW, seconds());
        let wrong = access.set_factor(at(), &eve, (NEW, &code(false)), NONE);
        assert!(matches!(wrong, Err(No::Failed(Failed::Asked(w))) if w.contains("clock")));
        let nobody = access.set_factor(at(), "0123", (NEW, &shown), NONE);
        assert!(matches!(nobody, Err(No::Late)));

        // Two who know the password set one up at once: the second is told.
        let other = half(&access, "eve");
        let done = access.set_factor(at(), &eve, (NEW, &shown), NONE).unwrap();
        assert_eq!(
            (done.recovery_codes.len(), done.who.recovery_codes),
            (10, 10)
        );
        let mine = done.secret.unwrap();
        assert_ne!(mine, eve);
        assert_eq!(access.whose(&mine), Some(done.who));
        assert!(!is_half(&access, &eve) && !is_half(&access, &other));
        let late = access.set_factor(at(), &other, (SECRET, &code(false)), NONE);
        assert!(matches!(late, Err(No::Late)));
        assert_eq!(factor_of(&access, "eve").secret, NEW);
        let kept = Store::new(dir.path()).read().unwrap();
        assert_eq!(
            kept.account("eve").unwrap().factor,
            Some(factor_of(&access, "eve"))
        );

        // The code that set it up is used.
        let next = half(&access, "eve");
        assert!(matches!(access.confirm(None, &next, &shown), Err(No::Used)));
        let recovery = done.recovery_codes.first().unwrap();
        assert!(access.confirm(None, &next, recovery).unwrap().recovery);
    }

    #[test]
    fn a_password_alone_does_not_change_the_factor_there_is() {
        let (_dir, access) = hub();
        let theirs = half(&access, "gembit");
        let shown = code_at(&NEW, seconds());
        let right = code(false);
        for code in ["", "000000", &right] {
            let password = PASSWORD;
            let again = Again { password, code };
            let e = access.set_factor(None, &theirs, (NEW, &shown), again);
            assert!(matches!(e, Err(No::Failed(Failed::Asked(_)))), "{code}");
            let e = access.new_recovery_codes(None, &theirs, again);
            assert!(matches!(e, Err(No::Late)), "{code}");
        }
        assert_eq!(factor_of(&access, "gembit").secret, SECRET);
    }

    #[test]
    fn another_factor_takes_the_password_and_a_code_and_ends_the_other_sessions() {
        let (_dir, access) = hub();
        let [here, there] = ["gembit", "gembit"].map(|n| access.secret_of(n));
        let between = half(&access, "gembit");
        let shown = code_at(&NEW, seconds());
        let set = |password: &str, code: &str| {
            let again = Again { password, code };
            access.set_factor(at(), &here, (NEW, &shown), again)
        };
        let now = code(false);
        assert!(matches!(set("not the password", &now), Err(No::Password)));
        assert!(matches!(set(PASSWORD, "000000"), Err(No::Code)));
        assert_eq!(factor_of(&access, "gembit").secret, SECRET);
        let done = set(PASSWORD, &now).unwrap();
        assert!(done.secret.is_none() && done.recovery_codes.len() == 10);
        assert_eq!(factor_of(&access, "gembit").secret, NEW);
        assert_eq!(access.whose(&here), Some(done.who));
        assert_eq!(access.whose(&there), None);
        assert!(!is_half(&access, &between));
        assert!(access.raw().tries.is_empty());
    }

    #[test]
    fn new_recovery_codes_end_the_old_ones_and_nothing_else() {
        let (_dir, access) = hub();
        let [here, there] = ["gembit", "gembit"].map(|n| access.secret_of(n));
        let make = |password: &str, code: &str| {
            let again = Again { password, code };
            access.new_recovery_codes(at(), &here, again)
        };
        let now = code(false);
        assert!(matches!(make("not the password", &now), Err(No::Password)));
        assert!(matches!(make(PASSWORD, "000000"), Err(No::Code)));
        let codes = make(PASSWORD, &now).unwrap();
        assert_eq!(access.whose(&here).unwrap().recovery_codes, 10);
        assert!(access.whose(&there).is_some());
        assert_eq!(factor_of(&access, "gembit").secret, SECRET);
        let next = half(&access, "gembit");
        assert!(matches!(
            access.confirm(None, &next, RECOVERY),
            Err(No::Code)
        ));
        access.confirm(None, &next, codes.last().unwrap()).unwrap();
        assert!(access.raw().tries.is_empty());
    }
}
