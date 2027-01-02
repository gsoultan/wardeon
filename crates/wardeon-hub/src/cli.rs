// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! `wardeon-hub account` and `wardeon-hub agent`: who may use the hub, from
//! a shell on its host.
//!
//! This is how the first account is made. There is no page that lets
//! whoever finds a new hub first take it over: making an account needs the
//! right to write in the hub's folder. A running hub notices within a
//! second.

use std::io::{self, BufRead, Write};

use crate::access::KEY_PREFIX;
use crate::accounts::{Account, Agent, Failed, Role, Store};
use crate::clouds::is_account;
use crate::config::Settings;
use crate::devices::is_device;
use crate::secret::{self, MAX_PASSWORD_BYTES, MIN_PASSWORD_CHARS, Password};
use crate::state;

/// What `wardeon-hub --help` says.
pub const HELP: &str = "\
wardeon-hub                              run the hub
wardeon-hub account add NAME [--analyst | --viewer]
                                         add an account for the console, and print its password
wardeon-hub account role NAME ROLE       let an account do more or less: admin, analyst or viewer
wardeon-hub account password NAME        give an account another password, and print it
wardeon-hub account reset-2fa NAME       forget an account's second factor, so it sets up another
wardeon-hub account remove NAME
wardeon-hub account list
wardeon-hub agent add NAME               add an agent or a gateway, and print its key
wardeon-hub agent key NAME               give an agent another key, and print it
wardeon-hub agent remove NAME
wardeon-hub agent list
wardeon-hub update                       as root: install the newest release
wardeon-hub update --undo                as root: put back the version before the last update
wardeon-hub --version

An account may see and change everything; with --analyst see everything and work on alerts; with
--viewer only see. It sets up a second factor, an app on a phone that shows codes, the first time it
signs in.
With --password-stdin, `account add` and `account password` read the password from the first line
of standard input instead of making one.

The hub's settings are environment variables; see the README. WARDEON_HUB_DATA names the folder
all of this is kept in, /var/lib/wardeon if unset.
";

fn wrong(why: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, why.into())
}

/// Runs the command in `args`, which follow the program's name. Prints only
/// what was asked for on `out`, so a script can take it, and the rest on
/// `aside`.
///
/// # Errors
/// If there is no such command, it makes no sense, or the file cannot be
/// changed.
pub fn run(
    args: &[&str],
    settings: &Settings,
    input: &mut dyn BufRead,
    out: &mut dyn Write,
    aside: &mut dyn Write,
) -> io::Result<()> {
    let store = Store::new(&settings.data);
    let change = |f: &mut dyn FnMut(&mut crate::accounts::Book) -> Result<(), String>| {
        store.change(f).map_err(|e| match e {
            Failed::Asked(why) => wrong(why),
            Failed::File(e) => e,
        })
    };
    let (flags, words): (Vec<&str>, Vec<&str>) = args.iter().partition(|a| a.starts_with("--"));
    let has = |f: &str| flags.contains(&f);
    let allowed: &[&str] = match words.as_slice() {
        ["account", "add", _] => &["--analyst", "--viewer", "--password-stdin"],
        ["account", "password", _] => &["--password-stdin"],
        _ => &[],
    };
    if let Some(f) = flags.iter().find(|f| !allowed.contains(f)) {
        return Err(wrong(format!("{f} does not go here\n\n{HELP}")));
    }
    let added = state::now() / 1_000_000_000;
    match words.as_slice() {
        ["account", "add", name] => {
            // Before a password is read: it is not to be typed in vain.
            let role = match (has("--analyst"), has("--viewer")) {
                (true, true) => return Err(wrong("either --analyst or --viewer")),
                (true, false) => Role::Analyst,
                (false, true) => Role::Viewer,
                (false, false) => Role::Admin,
            };
            let (text, made) = password(has("--password-stdin"), input)?;
            let password = Password::new(&text)?;
            change(&mut |b| {
                b.add_account(Account {
                    name: (*name).to_owned(),
                    role,
                    password: password.clone(),
                    added,
                    factor: None,
                })
            })?;
            say(out, aside, &text, made, &format!("{name} is added"))
        }
        ["account", "role", name, word] => {
            let role = Role::parse(word)
                .ok_or_else(|| wrong(format!("a role is admin, analyst or viewer, not {word}")))?;
            change(&mut |b| b.set_role(name, role))?;
            writeln!(aside, "{name} is now {word}")
        }
        ["account", "password", name] => {
            let (text, made) = password(has("--password-stdin"), input)?;
            let password = Password::new(&text)?;
            change(&mut |b| b.set_password(name, password.clone()))?;
            let what = format!("{name} has another password, and is signed out everywhere");
            say(out, aside, &text, made, &what)
        }
        ["account", "reset-2fa", name] => {
            change(&mut |b| b.forget_factor(name))?;
            writeln!(
                aside,
                "{name} is signed out everywhere, and sets up a new second factor when signing in \
                 next. If the phone or the recovery codes may be in the hands of somebody else, \
                 give the account another password as well: wardeon-hub account password {name}"
            )
        }
        ["account", "remove", name] => {
            change(&mut |b| b.remove_account(name))?;
            writeln!(aside, "{name} is removed and signed out")
        }
        ["account", "list"] => {
            for a in store.read()?.accounts {
                let factor = a.factor.map_or("no-2fa", |_| "2fa");
                writeln!(out, "{} {} {factor}", a.name, a.role.word())?;
            }
            Ok(())
        }
        ["agent", "add", name] => {
            if is_device(&settings.data, name)? {
                return Err(wrong(format!("there is a device called {name} already")));
            }
            if is_account(&settings.data, name)? {
                let why = format!("there is a cloud account called {name} already");
                return Err(wrong(why));
            }
            let key = secret::token(KEY_PREFIX)?;
            change(&mut |b| {
                b.add_agent(Agent {
                    name: (*name).to_owned(),
                    key: secret::digest(&key),
                    added,
                })
            })?;
            writeln!(
                aside,
                "{name} is added. This is its key, which is not shown again:"
            )?;
            writeln!(out, "{key}")
        }
        ["agent", "key", name] => {
            let key = secret::token(KEY_PREFIX)?;
            change(&mut |b| b.set_key(name, secret::digest(&key)))?;
            writeln!(
                aside,
                "The old key of {name} no longer works. This is the new one, which is not shown \
                 again:"
            )?;
            writeln!(out, "{key}")
        }
        ["agent", "remove", name] => {
            change(&mut |b| b.remove_agent(name))?;
            writeln!(aside, "{name} is removed; its key no longer works")
        }
        ["agent", "list"] => {
            for a in store.read()?.agents {
                writeln!(out, "{}", a.name)?;
            }
            Ok(())
        }
        _ => Err(wrong(format!("there is no such command\n\n{HELP}"))),
    }
}

/// The password on standard input, or a new one. Says whether it was made
/// here.
fn password(given: bool, input: &mut dyn BufRead) -> io::Result<(String, bool)> {
    if !given {
        return Ok((secret::new_password()?, true));
    }
    let mut line = String::new();
    // Bounded: one byte more than the longest, and the end of the line.
    io::Read::take(input, MAX_PASSWORD_BYTES as u64 + 2).read_line(&mut line)?;
    let text = line.trim_end_matches(['\r', '\n']);
    if text.chars().count() < MIN_PASSWORD_CHARS || text.len() > MAX_PASSWORD_BYTES {
        return Err(wrong(format!(
            "a password is at least {MIN_PASSWORD_CHARS} characters, such as a few words, and at \
             most {MAX_PASSWORD_BYTES} bytes"
        )));
    }
    Ok((text.to_owned(), false))
}

fn say(
    out: &mut dyn Write,
    aside: &mut dyn Write,
    password: &str,
    made: bool,
    what: &str,
) -> io::Result<()> {
    if !made {
        return writeln!(aside, "{what}");
    }
    writeln!(
        aside,
        "{what}. This is the password, which is not shown again; the console can change it:"
    )?;
    writeln!(out, "{password}")
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::accounts::Book;
    use crate::factor::Factor;
    use crate::testing::Dir;

    struct Shell(Dir, Settings);

    impl Shell {
        fn new() -> Shell {
            let dir = Dir::new();
            let data = dir.path().display().to_string();
            let s = Settings::read(|n| (n == "WARDEON_HUB_DATA").then(|| data.clone()));
            Shell(dir, s.unwrap())
        }

        /// What a command printed, or the first line of why it did not work.
        fn run(&self, line: &str, input: &str) -> Result<String, String> {
            let args: Vec<_> = line.split(' ').collect();
            let mut out = Vec::new();
            run(
                &args,
                &self.1,
                &mut input.as_bytes(),
                &mut out,
                &mut io::sink(),
            )
            .map(|()| String::from_utf8(out).unwrap().trim_end().to_owned())
            .map_err(|e| e.to_string().lines().next().unwrap_or_default().to_owned())
        }

        fn book(&self) -> Book {
            Store::new(self.0.path()).read().unwrap()
        }
    }

    #[test]
    fn an_account_gets_the_password_that_is_printed() {
        let sh = Shell::new();
        let password = sh.run("account add gembit", "").unwrap();
        sh.run(
            "account add eve --viewer --password-stdin",
            "fifteen letters\n",
        )
        .unwrap();
        let book = sh.book();
        let [g, e] = ["gembit", "eve"].map(|n| book.account(n).unwrap());
        assert!(g.password.is(&password) && g.role == Role::Admin);
        assert!(e.password.is("fifteen letters") && e.role == Role::Viewer);
        assert_eq!(
            sh.run("account list", "").unwrap(),
            "gembit admin no-2fa\neve viewer no-2fa"
        );
        sh.run("account add ann --analyst", "").unwrap();
        assert_eq!(sh.book().account("ann").unwrap().role, Role::Analyst);
        sh.run("account role ann viewer", "").unwrap();
        assert_eq!(sh.book().account("ann").unwrap().role, Role::Viewer);
        sh.run("account role ann analyst", "").unwrap();
        for (line, why) in [
            ("account role ann boss", "not boss"),
            ("account role bob viewer", "no account called bob"),
            ("account add bob --viewer --analyst", "either"),
        ] {
            let said = sh.run(line, "").unwrap_err();
            assert!(said.contains(why), "{said}");
        }
        assert!(
            sh.run("account list", "")
                .unwrap()
                .contains("ann analyst no-2fa")
        );
        sh.run("account remove ann", "").unwrap();
        let new = sh.run("account password gembit", "").unwrap();
        assert!(sh.book().account("gembit").unwrap().password.is(&new));
        sh.run("account remove gembit", "").unwrap();
        assert_eq!(sh.run("account list", "").unwrap(), "eve viewer no-2fa");
    }

    #[test]
    fn a_second_factor_that_is_lost_can_be_forgotten() {
        let sh = Shell::new();
        sh.run("account add gembit", "").unwrap();
        let (factor, _) = Factor::new([7; 20]).unwrap();
        Store::new(sh.0.path())
            .change(|b| b.set_factor("gembit", None, factor))
            .unwrap();
        let list = || sh.run("account list", "").unwrap();
        assert_eq!(list(), "gembit admin 2fa");
        let password = sh.book().account("gembit").unwrap().password.clone();
        assert_eq!(sh.run("account reset-2fa gembit", "").unwrap(), "");
        assert_eq!(list(), "gembit admin no-2fa");
        assert_eq!(sh.book().account("gembit").unwrap().password, password);
        let e = sh.run("account reset-2fa gembit", "").unwrap_err();
        assert!(e.contains("has no second factor"), "{e}");
    }

    #[test]
    fn an_agent_gets_the_key_that_is_printed() {
        let sh = Shell::new();
        let key = sh.run("agent add web-1", "").unwrap();
        assert!(key.starts_with("wardeon_agent_"));
        let of = |b: Book| b.agents.first().map(|a| a.key);
        assert_eq!(of(sh.book()), Some(secret::digest(&key)));
        let new = sh.run("agent key web-1", "").unwrap();
        assert_ne!(key, new);
        assert_eq!(of(sh.book()), Some(secret::digest(&new)));
        assert_eq!(sh.run("agent list", "").unwrap(), "web-1");
        sh.run("agent remove web-1", "").unwrap();
        assert_eq!(sh.run("agent list", "").unwrap(), "");
    }

    #[test]
    fn what_makes_no_sense_changes_nothing_and_says_why() {
        let sh = Shell::new();
        for (line, input, why) in [
            ("account", "", "no such command"),
            ("serve", "", "no such command"),
            ("agent add", "", "no such command"),
            ("agent add a b", "", "no such command"),
            ("agent add web-1 --viewer", "", "does not go here"),
            ("account add x --admin", "", "does not go here"),
            ("agent add wardeon-hub", "", "own name"),
            ("agent key web-1", "", "no agent"),
            ("account password x", "", "no account"),
            ("account reset-2fa x", "", "no account"),
            ("account add x --password-stdin", "", "at least 15"),
            (
                "account add x --password-stdin",
                "too short\n",
                "at least 15",
            ),
        ] {
            let e = sh.run(line, input).unwrap_err();
            assert!(e.contains(why), "{line}: {e}");
        }
        let long = "x".repeat(5000);
        let e = sh.run("account add x --password-stdin", &long);
        assert!(e.unwrap_err().contains("at most 256"));
        assert_eq!(sh.book(), Book::default());
    }
}
