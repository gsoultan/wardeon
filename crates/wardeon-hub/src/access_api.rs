// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Signing in and the agents' keys, as the console asks for them:
//! `AccessService` and `AgentService`.
//!
//! What anybody does here becomes an event of the hub's own, so who signed
//! in, who failed to and who added a key is found by a search and seen by
//! the rules like everything else.

use std::net::IpAddr;
use std::sync::Arc;

use kinetio_http::Request;
use kinetio_http::grpc::{Context, Status};
use wardeon_core::{Event, Limits, Severity, ecs, source};

use crate::access::{KEY_PREFIX, Seen, Who, address, cookie, set_cookie};
use crate::accounts::{self, Failed, MAX_NAME_BYTES};
use crate::api::{Api, count, limit};
use crate::proto::wardeon::v1::{
    AccessService, AddAgentRequest, AddAgentResponse, Agent, AgentService, AgentState,
    ChangePasswordRequest, ChangePasswordResponse, GetSessionRequest, GetSessionResponse,
    ListAgentsRequest, ListAgentsResponse, RemoveAgentRequest, RemoveAgentResponse,
    ReplaceAgentKeyRequest, ReplaceAgentKeyResponse, Role, Session, SignInRequest, SignInResponse,
    SignOutRequest, SignOutResponse,
};
use crate::secret::{self, MAX_PASSWORD_BYTES, MIN_PASSWORD_CHARS, Password};
use crate::state::now;

/// How the agents of this project introduce themselves. They call every
/// minute whether they have something to send or not.
const AGENT: &str = "wardeon-agent/";
/// Three calls missed.
const SILENT_AFTER: i64 = 3 * 60 * 1_000_000_000;

/// What somebody did in the console.
struct Deed<'a> {
    category: &'static str,
    action: &'static str,
    done: bool,
    /// Who did it, if that is known.
    account: Option<&'a str>,
    from: Option<IpAddr>,
    message: String,
}

impl Api {
    /// Records `deed`. A hub that cannot store events says so elsewhere,
    /// and still lets people in to see it.
    async fn record(&self, deed: Deed<'_>) {
        let mut e = Event::new(now(), source::HUB, Limits::DEFAULT);
        e.set_severity(if deed.done {
            Severity::Info
        } else {
            Severity::Low
        });
        let from = deed.from.map_or_else(String::new, |a| a.to_string());
        let on = if from.is_empty() { "" } else { " from " };
        e.set_message(&format!("{}{on}{from}", deed.message));
        e.push_field("event.category", deed.category);
        e.push_field(ecs::EVENT_ACTION, deed.action);
        let outcome = if deed.done { "success" } else { "failure" };
        e.push_field(ecs::EVENT_OUTCOME, outcome);
        for (name, value) in [
            (ecs::USER_NAME, deed.account.unwrap_or_default()),
            (ecs::SOURCE_IP, &from),
        ] {
            if !value.is_empty() {
                e.push_field(name, value);
            }
        }
        self.ingest.note(&e).await;
    }

    /// Changes who may use the hub, on a thread that may wait for the disk.
    async fn change(
        &self,
        change: impl FnOnce(&mut accounts::Book) -> Result<(), String> + Send + 'static,
    ) -> Result<(), Status> {
        let access = Arc::clone(&self.access);
        kinetio::spawn_blocking(move || access.change(change))
            .await
            .map_err(|e| match e {
                Failed::Asked(why) => Status::invalid_argument(why),
                Failed::File(e) => {
                    eprintln!("wardeon-hub: {e}");
                    Status::internal("the hub could not store this; its log says why")
                }
            })
    }

    /// Records what an administrator did to an agent.
    async fn agent_changed(&self, req: &Request<'_>, action: &'static str, message: String) {
        let who = self.access.session(req).map(|w| w.name);
        let who = who.as_deref();
        self.record(Deed {
            category: "configuration",
            action,
            done: true,
            account: who,
            from: address(req),
            message: format!("{} {message}", who.unwrap_or("someone")),
        })
        .await;
    }
}

fn session(who: Who) -> Session {
    Session {
        account: who.name,
        role: match who.role {
            accounts::Role::Viewer => Role::Viewer,
            accounts::Role::Admin => Role::Admin,
        },
    }
}

fn no_random(e: std::io::Error) -> Status {
    eprintln!("wardeon-hub: {e}");
    Status::internal("the hub could not make a secret; its log says why")
}

impl AccessService for Api {
    async fn get_session(
        &self,
        ctx: Context<'_>,
        _req: GetSessionRequest,
    ) -> Result<GetSessionResponse, Status> {
        Ok(GetSessionResponse {
            session: self.access.session(&ctx).map(session),
            no_accounts: !self.access.has_accounts(),
        })
    }

    async fn sign_in(
        &self,
        ctx: Context<'_>,
        req: SignInRequest,
    ) -> Result<SignInResponse, Status> {
        let attempt = self.access.attempt(&ctx)?;
        let access = Arc::clone(&self.access);
        let name = req.account.trim().to_owned();
        let known = access.is_account(&name);
        let account = name.clone();
        let result = kinetio::spawn_blocking(move || {
            if req.password.len() > MAX_PASSWORD_BYTES {
                return Ok(None);
            }
            access.sign_in(&attempt, &name, &req.password)
        })
        .await
        .map_err(no_random)?;
        let Some((who, secret)) = result else {
            // People type a password where the name goes, so a name that is
            // not an account's is not repeated.
            let account = known.then_some(account.as_str());
            self.record(Deed {
                category: "authentication",
                action: "console-login",
                done: false,
                account,
                from: address(&ctx),
                message: format!(
                    "Failed sign-in to the console as {}",
                    account.unwrap_or("an account that does not exist")
                ),
            })
            .await;
            return Err(Status::unauthenticated(
                "the name or the password is not right",
            ));
        };
        ctx.add_header("set-cookie", set_cookie(&ctx, self.tls(), Some(&secret)))?;
        self.record(Deed {
            category: "authentication",
            action: "console-login",
            done: true,
            account: Some(&who.name),
            from: address(&ctx),
            message: format!("{} signed in to the console", who.name),
        })
        .await;
        Ok(SignInResponse {
            session: Some(session(who)),
        })
    }

    async fn sign_out(
        &self,
        ctx: Context<'_>,
        _req: SignOutRequest,
    ) -> Result<SignOutResponse, Status> {
        self.access.sign_out(&ctx);
        ctx.add_header("set-cookie", set_cookie(&ctx, self.tls(), None))?;
        Ok(SignOutResponse {})
    }

    async fn change_password(
        &self,
        ctx: Context<'_>,
        req: ChangePasswordRequest,
    ) -> Result<ChangePasswordResponse, Status> {
        let who = self.access.who(&ctx, accounts::Role::Viewer)?;
        if req.new_password.chars().count() < MIN_PASSWORD_CHARS
            || req.new_password.len() > MAX_PASSWORD_BYTES
        {
            return Err(Status::invalid_argument(format!(
                "a password is at least {MIN_PASSWORD_CHARS} characters, such as a few words, \
                 and at most {MAX_PASSWORD_BYTES} bytes"
            )));
        }
        let attempt = self.access.attempt(&ctx)?;
        let access = Arc::clone(&self.access);
        let secret = cookie(&ctx).unwrap_or_default().to_owned();
        let name = who.name.clone();
        let changed = kinetio::spawn_blocking(move || {
            if !access.is_password(&attempt, &name, &req.password) {
                return Ok(false);
            }
            let new = Password::new(&req.new_password).map_err(Failed::File)?;
            access.set_password(&attempt, &secret, &name, new)?;
            Ok(true)
        })
        .await
        .map_err(|e: Failed| {
            eprintln!("wardeon-hub: {e}");
            Status::internal("the hub could not store the password; its log says why")
        })?;
        self.record(Deed {
            category: "configuration",
            action: "password-changed",
            done: changed,
            account: Some(&who.name),
            from: address(&ctx),
            message: if changed {
                format!("{} changed their password", who.name)
            } else {
                format!("{} gave a wrong password to change it", who.name)
            },
        })
        .await;
        if !changed {
            return Err(Status::invalid_argument(
                "the current password is not right",
            ));
        }
        Ok(ChangePasswordResponse {})
    }
}

/// What an agent last seen like this is doing at `now`.
fn agent_state(seen: &Seen, now: i64) -> AgentState {
    if seen.at == 0 {
        AgentState::NotSeen
    } else if now.saturating_sub(seen.at) < SILENT_AFTER {
        AgentState::Reporting
    } else if seen.client.starts_with(AGENT) {
        AgentState::Silent
    } else {
        AgentState::Quiet
    }
}

impl AgentService for Api {
    async fn list_agents(
        &self,
        _ctx: Context<'_>,
        req: ListAgentsRequest,
    ) -> Result<ListAgentsResponse, Status> {
        if req.filter.len() > MAX_NAME_BYTES {
            return Err(Status::invalid_argument(format!(
                "a filter is at most {MAX_NAME_BYTES} bytes"
            )));
        }
        let filter = req.filter.to_lowercase();
        let now = now();
        let mut all: Vec<Agent> = self
            .access
            .agents()
            .into_iter()
            .filter(|(name, ..)| name.to_lowercase().contains(&filter))
            .map(|(name, added, seen)| Agent {
                name,
                added_unix_nanos: added.saturating_mul(1_000_000_000),
                state: agent_state(&seen, now),
                last_seen_unix_nanos: seen.at,
                events: seen.events,
                client: seen.client,
            })
            .collect();
        // By name already, and a stable sort keeps that.
        all.sort_by_key(|a| a.state != AgentState::Silent);
        let (unknown_calls, from) = self.access.strangers();
        Ok(ListAgentsResponse {
            total: count(all.len()),
            agents: all
                .into_iter()
                .skip(usize::try_from(req.offset).unwrap_or(usize::MAX))
                .take(limit(req.limit, 100, 500))
                .collect(),
            unknown_calls,
            unknown_address: from.map_or_else(String::new, |a| a.to_string()),
        })
    }

    async fn add_agent(
        &self,
        ctx: Context<'_>,
        req: AddAgentRequest,
    ) -> Result<AddAgentResponse, Status> {
        let key = secret::token(KEY_PREFIX).map_err(no_random)?;
        let agent = accounts::Agent {
            name: req.name.clone(),
            key: secret::digest(&key),
            added: now() / 1_000_000_000,
        };
        self.change(move |b| b.add_agent(agent)).await?;
        self.agent_changed(&ctx, "agent-added", format!("added the agent {}", req.name))
            .await;
        Ok(AddAgentResponse { key })
    }

    async fn replace_agent_key(
        &self,
        ctx: Context<'_>,
        req: ReplaceAgentKeyRequest,
    ) -> Result<ReplaceAgentKeyResponse, Status> {
        let key = secret::token(KEY_PREFIX).map_err(no_random)?;
        let (name, new) = (req.name.clone(), secret::digest(&key));
        self.change(move |b| b.set_key(&name, new)).await?;
        let what = format!("replaced the key of the agent {}", req.name);
        self.agent_changed(&ctx, "agent-key-replaced", what).await;
        Ok(ReplaceAgentKeyResponse { key })
    }

    async fn remove_agent(
        &self,
        ctx: Context<'_>,
        req: RemoveAgentRequest,
    ) -> Result<RemoveAgentResponse, Status> {
        let name = req.name.clone();
        self.change(move |b| b.remove_agent(&name)).await?;
        let what = format!("removed the agent {}", req.name);
        self.agent_changed(&ctx, "agent-removed", what).await;
        Ok(RemoveAgentResponse {})
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_an_agent_that_should_call_is_silent() {
        let now = 1_000 * 1_000_000_000;
        let seen = |ago: i64, client: &str| Seen {
            at: now - ago * 1_000_000_000,
            events: 0,
            client: client.into(),
        };
        for (s, want) in [
            (Seen::default(), AgentState::NotSeen),
            (seen(5, ""), AgentState::Reporting),
            (seen(179, "wardeon-agent/0.0.1"), AgentState::Reporting),
            (seen(181, "wardeon-agent/0.0.1"), AgentState::Silent),
            (seen(181, "connect-go/1.19"), AgentState::Quiet),
        ] {
            assert_eq!(agent_state(&s, now), want, "{s:?}");
        }
    }
}
