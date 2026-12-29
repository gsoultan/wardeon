// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What several of the hub's tests share.

use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use crate::accounts::{Account, Agent, Book, Role, Store};
use crate::secret::{Password, digest};

/// The password of every account of [`people`].
pub const PASSWORD: &str = "correct horse battery";

/// Adds an administrator, a viewer and some agents to the hub in `dir`,
/// unless they are there. Their passwords take no time to check.
pub fn people(dir: &Path) {
    let done = Store::new(dir).change(|b: &mut Book| {
        if !b.accounts.is_empty() {
            return Ok(());
        }
        let password = Password::with(PASSWORD, NonZeroU32::MIN).map_err(|e| e.to_string())?;
        for (name, role) in [("gembit", Role::Admin), ("eve", Role::Viewer)] {
            b.add_account(Account {
                name: name.into(),
                role,
                password: password.clone(),
                added: 0,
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
