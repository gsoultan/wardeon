// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What several of the hub's tests share.

use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use crate::accounts::{Account, Agent, Book, Role, Store};
use crate::factor::{Factor, Secret, code_at};
use crate::secret::{Password, digest};
use crate::state;

/// The password of every account of [`people`].
pub const PASSWORD: &str = "correct horse battery";

/// The secret of the second factor of every account of [`people`].
pub const SECRET: Secret = *b"a secret of 20 bytes";
/// The one recovery code each has.
pub const RECOVERY: &str = "abcde-fghjk-mnpqr";

/// What the app shows, or with `next` what it shows after that. The hub
/// takes both, in this order.
pub fn code(next: bool) -> String {
    code_at(
        &SECRET,
        state::now() / 1_000_000_000 + if next { 30 } else { 0 },
    )
}

/// Adds an administrator, an analyst, a viewer and some agents to the hub in
/// `dir`, unless they are there. Their passwords take no time to check.
pub fn people(dir: &Path) {
    let done = Store::new(dir).change(|b: &mut Book| {
        if !b.accounts.is_empty() {
            return Ok(());
        }
        let password = Password::with(PASSWORD, NonZeroU32::MIN).map_err(|e| e.to_string())?;
        for (name, role) in [
            ("gembit", Role::Admin),
            ("ann", Role::Analyst),
            ("eve", Role::Viewer),
        ] {
            b.add_account(Account {
                name: name.into(),
                role,
                password: password.clone(),
                added: 0,
                factor: Some(Factor {
                    secret: SECRET,
                    recovery: vec![digest(&RECOVERY.replace('-', ""))],
                }),
            })?;
        }
        for name in ["web-01", "web-02", &"s".repeat(128)] {
            b.add_agent(Agent {
                name: name.into(),
                key: digest(&key(name)),
                added: 0,
            })?;
        }
        Ok(())
    });
    assert!(done.is_ok(), "{done:?}");
}

/// The key of an agent of [`people`].
pub fn key(name: &str) -> String {
    format!("wardeon_agent_of_{name}")
}

/// An empty folder of the test's own, deleted with it.
pub struct Dir(PathBuf);

impl Dir {
    pub fn new() -> Dir {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("wardeon-hub-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        assert!(std::fs::create_dir_all(&path).is_ok(), "{path:?}");
        Dir(path)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
