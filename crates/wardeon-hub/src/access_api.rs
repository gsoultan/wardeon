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
use std::time::Instant;

use kinetio_http::Request;
use kinetio_http::grpc::{Context, Status};
use wardeon_core::{Event, Limits, Severity, ecs, source};

use crate::access::{
    Again, Begun, HALF_AGE, KEY_PREFIX, Next, No, SESSION_AGE, Who, address, cookie, set_cookie,
    sign_in_first,
};
use crate::accounts::{self, Failed, MAX_NAME_BYTES};
use crate::api::{Api, count, limit};
use crate::factor;
use crate::proto::wardeon::v1::{
    AccessService, AddAgentRequest, AddAgentResponse, Agent, AgentService, AgentState,
    ChangePasswordRequest, ChangePasswordResponse, ConfirmSignInRequest, ConfirmSignInResponse,
    GetSessionRequest, GetSessionResponse, ListAgentsRequest, ListAgentsResponse,
    NewRecoveryCodesRequest, NewRecoveryCodesResponse, NewSecondFactorRequest,
    NewSecondFactorResponse, NextStep, RemoveAgentRequest, RemoveAgentResponse,
    ReplaceAgentKeyRequest, ReplaceAgentKeyResponse, Role, Session, SetSecondFactorRequest,
    SetSecondFactorResponse, SignInRequest, SignInResponse, SignOutRequest, SignOutResponse,
};
use crate::secret::{self, MAX_PASSWORD_BYTES, MIN_PASSWORD_CHARS, Password};
use crate::state::now;

/// What somebody did in the console.
pub(crate) struct Deed<'a> {
    pub category: &'static str,
    pub action: &'static str,
    pub done: bool,
    /// Who did it, if that is known.
    pub account: Option<&'a str>,
    pub from: Option<IpAddr>,
    pub message: String,
}

impl Deed<'_> {
    /// The event that says so, about `host`.
    pub(crate) fn on(&self, host: &str) -> Event {
        let mut e = Event::new(now(), source::HUB, Limits::DEFAULT);
        e.set_severity(if self.done {
            Severity::Info
        } else {
            Severity::Low
        });
        let from = self.from.map_or_else(String::new, |a| a.to_string());
        let on = if from.is_empty() { "" } else { " from " };
        e.set_message(&format!("{}{on}{from}", self.message));
        e.push_field("event.category", self.category);
        e.push_field(ecs::EVENT_ACTION, self.action);
        let outcome = if self.done { "success" } else { "failure" };
        e.push_field(ecs::EVENT_OUTCOME, outcome);
        for (name, value) in [
            (ecs::USER_NAME, self.account.unwrap_or_default()),
            (ecs::SOURCE_IP, &from),
            (ecs::HOST_NAME, host),
        ] {
            if !value.is_empty() {
                e.push_field(name, value);
            }
        }
        e
    }
}

impl Api {
    /// Records `deed`. A hub that cannot store events says so elsewhere,
    /// and still lets people in to see it.
    pub(crate) async fn record(&self, deed: Deed<'_>) {
        self.record_on("", deed).await;
    }

    /// Records `deed`, which is about `host`.
    pub(crate) async fn record_on(&self, host: &str, deed: Deed<'_>) {
        self.ingest.note(&deed.on(host)).await;
    }

    /// Changes who may use the hub, on a thread that may wait for the disk.
    async fn change(
        &self,
        change: impl FnOnce(&mut accounts::Book) -> Result<(), String> + Send + 'static,
    ) -> Result<(), Status> {
        let access = Arc::clone(&self.access);
        kinetio::spawn_blocking(move || access.change(change))
            .await
            .map_err(failed)
    }

    /// Records that `account` did this to how it signs in.
    async fn own(&self, ctx: &Request<'_>, account: &str, action: &'static str, what: &str) {
        self.record(Deed {
            category: "configuration",
            action,
            done: true,
            account: Some(account),
            from: address(ctx),
            message: format!("{account} {what}"),
        })
        .await;
    }

    /// Records that `who` is in now.
    async fn signed_in(&self, ctx: &Request<'_>, who: &Who) {
        self.record(Deed {
            category: "authentication",
            action: "console-login",
            done: true,
            account: Some(&who.name),
            from: address(ctx),
            message: format!("{} signed in to the console", who.name),
        })
        .await;
    }

    /// What `account` is told who is not let further, which is recorded.
    async fn refused(&self, ctx: &Request<'_>, account: &str, no: No) -> Status {
        let (action, what) = match &no {
            No::Code => ("console-code", "gave a wrong code for the second factor"),
            No::Used => ("console-code", "gave a code that was used before"),
            No::Password => (
                "second-factor-changed",
                "gave a wrong password to change the second factor",
            ),
            No::Late | No::Wait(_) | No::Failed(_) => ("", ""),
        };
        if !action.is_empty() {
            self.record(Deed {
                category: "authentication",
                action,
                done: false,
                account: Some(account),
                from: address(ctx),
                message: format!("{account} {what}"),
            })
            .await;
        }
        match no {
            No::Late => Status::unauthenticated("it took too long; sign in again"),
            No::Password => Status::invalid_argument("the password is not right"),
            No::Code => Status::invalid_argument(
                "the code is not right; if it is what the app shows, the clock of the phone or \
                 of the hub's host is wrong",
            ),
            No::Used => Status::invalid_argument(
                "this code was used already, and each is good once; wait for the next one",
            ),
            No::Wait(status) => status,
            No::Failed(e) => failed(e),
        }
    }

    /// Who is calling, for a sentence.
    pub(crate) fn who(&self, req: &Request<'_>) -> String {
        let who = self.access.session(req).map(|w| w.name);
        who.unwrap_or_else(|| "someone".to_owned())
    }

    /// Records what an administrator changed.
    pub(crate) async fn changed(&self, req: &Request<'_>, action: &'static str, message: String) {
        self.did(req, "configuration", action, message).await;
    }

    /// Records what whoever is calling did.
    pub(crate) async fn did(
        &self,
        req: &Request<'_>,
        category: &'static str,
        action: &'static str,
        message: String,
    ) {
        self.did_on("", req, category, action, message).await;
    }

    /// Records what whoever is calling did about `host`.
    pub(crate) async fn did_on(
        &self,
        host: &str,
        req: &Request<'_>,
        category: &'static str,
        action: &'static str,
        message: String,
    ) {
        let who = self.access.session(req).map(|w| w.name);
        let who = who.as_deref();
        let deed = Deed {
            category,
            action,
            done: true,
            account: who,
            from: address(req),
            message: format!("{} {message}", who.unwrap_or("someone")),
        };
        self.record_on(host, deed).await;
    }
}

/// What is said of a change that could not be made.
pub(crate) fn failed(e: Failed) -> Status {
    match e {
        Failed::Asked(why) => Status::invalid_argument(why),
        Failed::File(e) => {
            eprintln!("wardeon-hub: {e}");
            Status::internal("the hub could not store this; its log says why")
        }
    }
}

fn session(who: Who) -> Session {
    Session {
        account: who.name,
        recovery_codes: count(who.recovery_codes),
        role: match who.role {
            accounts::Role::Viewer => Role::Viewer,
            accounts::Role::Analyst => Role::Analyst,
            accounts::Role::Admin => Role::Admin,
        },
    }
}

fn step(next: Next) -> NextStep {
    match next {
        Next::Code => NextStep::Code,
        Next::SetUp => NextStep::SetUp,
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
        let mut res = GetSessionResponse {
            no_accounts: !self.access.has_accounts(),
            ..GetSessionResponse::default()
        };
        match self.access.begun(&ctx) {
            Some(Begun::In(who)) => res.session = Some(session(who)),
            Some(Begun::Half(account, next)) => {
                (res.account, res.next_step) = (account, step(next));
            }
            None => {}
        }
        Ok(res)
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
        let Some((next, secret)) = result else {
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
        let cookie = set_cookie(&ctx, self.tls(), Some((&secret, HALF_AGE)));
        ctx.add_header("set-cookie", cookie)?;
        self.record(Deed {
            category: "authentication",
            action: "console-password",
            done: true,
            account: Some(&account),
            from: address(&ctx),
            message: format!("{account} gave the right password and is asked for a second factor"),
        })
        .await;
        Ok(SignInResponse {
            next_step: step(next),
        })
    }

    async fn confirm_sign_in(
        &self,
        ctx: Context<'_>,
        req: ConfirmSignInRequest,
    ) -> Result<ConfirmSignInResponse, Status> {
        let who = match self.access.begun(&ctx).ok_or_else(sign_in_first)? {
            // As when two tabs sign in at once.
            Begun::In(who) => {
                let session = Some(session(who));
                return Ok(ConfirmSignInResponse { session });
            }
            Begun::Half(account, _) => account,
        };
        let (access, from) = (Arc::clone(&self.access), address(&ctx));
        let secret = cookie(&ctx).unwrap_or_default().to_owned();
        let done = kinetio::spawn_blocking(move || access.confirm(from, &secret, &req.code)).await;
        let done = match done {
            Ok(done) => done,
            Err(no) => return Err(self.refused(&ctx, &who, no).await),
        };
        let cookie = set_cookie(&ctx, self.tls(), Some((&done.secret, SESSION_AGE)));
        ctx.add_header("set-cookie", cookie)?;
        if done.recovery {
            let left = done.who.recovery_codes;
            let what = format!("used a recovery code to sign in ({left} left)");
            self.own(&ctx, &who, "recovery-code-used", &what).await;
        }
        self.signed_in(&ctx, &done.who).await;
        Ok(ConfirmSignInResponse {
            session: Some(session(done.who)),
        })
    }

    async fn new_second_factor(
        &self,
        ctx: Context<'_>,
        _req: NewSecondFactorRequest,
    ) -> Result<NewSecondFactorResponse, Status> {
        let account = match self.access.begun(&ctx).ok_or_else(sign_in_first)? {
            Begun::In(who) => who.name,
            Begun::Half(account, _) => account,
        };
        let secret = factor::new_secret().map_err(no_random)?;
        Ok(NewSecondFactorResponse {
            secret: factor::base32(&secret),
            uri: factor::uri(&account, &secret),
        })
    }

    async fn set_second_factor(
        &self,
        ctx: Context<'_>,
        req: SetSecondFactorRequest,
    ) -> Result<SetSecondFactorResponse, Status> {
        let account = match self.access.begun(&ctx).ok_or_else(sign_in_first)? {
            Begun::In(who) => who.name,
            Begun::Half(account, _) => account,
        };
        let new = factor::unbase32(&req.secret)
            .ok_or_else(|| Status::invalid_argument("this is not a secret the hub gave"))?;
        let (access, from) = (Arc::clone(&self.access), address(&ctx));
        let secret = cookie(&ctx).unwrap_or_default().to_owned();
        let done = kinetio::spawn_blocking(move || {
            let again = Again {
                password: &req.password,
                code: &req.current_code,
            };
            access.set_factor(from, &secret, (new, &req.code), again)
        })
        .await;
        let done = match done {
            Ok(done) => done,
            Err(no) => return Err(self.refused(&ctx, &account, no).await),
        };
        if let Some(secret) = &done.secret {
            let cookie = set_cookie(&ctx, self.tls(), Some((secret, SESSION_AGE)));
            ctx.add_header("set-cookie", cookie)?;
            self.own(
                &ctx,
                &account,
                "second-factor-set",
                "set up a second factor",
            )
            .await;
            self.signed_in(&ctx, &done.who).await;
        } else {
            let what = "changed their second factor";
            self.own(&ctx, &account, "second-factor-changed", what)
                .await;
        }
        Ok(SetSecondFactorResponse {
            session: Some(session(done.who)),
            recovery_codes: done.recovery_codes,
        })
    }

    async fn new_recovery_codes(
        &self,
        ctx: Context<'_>,
        req: NewRecoveryCodesRequest,
    ) -> Result<NewRecoveryCodesResponse, Status> {
        let who = self.access.who(&ctx, accounts::Role::Viewer)?;
        let (access, from) = (Arc::clone(&self.access), address(&ctx));
        let secret = cookie(&ctx).unwrap_or_default().to_owned();
        let done = kinetio::spawn_blocking(move || {
            let again = Again {
                password: &req.password,
                code: &req.code,
            };
            access.new_recovery_codes(from, &secret, again)
        })
        .await;
        let recovery_codes = match done {
            Ok(codes) => codes,
            Err(no) => return Err(self.refused(&ctx, &who.name, no).await),
        };
        let what = "made new recovery codes";
        self.own(&ctx, &who.name, "recovery-codes-made", what).await;
        Ok(NewRecoveryCodesResponse { recovery_codes })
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
        let now = Instant::now();
        let mut all: Vec<Agent> = self
            .access
            .agents()
            .into_iter()
            .filter(|(name, ..)| name.to_lowercase().contains(&filter))
            .map(|(name, added, seen)| Agent {
                name,
                added_unix_nanos: added.saturating_mul(1_000_000_000),
                state: seen.state(now),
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
        // Their events are told apart by this name.
        if self.shared.devices.is_device(&req.name) {
            let why = format!("there is a device called {} already", req.name);
            return Err(Status::invalid_argument(why));
        }
        if self.ingest.clouds.is_account(&req.name) {
            let why = format!("there is a cloud account called {} already", req.name);
            return Err(Status::invalid_argument(why));
        }
        let key = secret::token(KEY_PREFIX).map_err(no_random)?;
        let agent = accounts::Agent {
            name: req.name.clone(),
            key: secret::digest(&key),
            added: now() / 1_000_000_000,
        };
        self.change(move |b| b.add_agent(agent)).await?;
        self.changed(&ctx, "agent-added", format!("added the agent {}", req.name))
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
        self.changed(&ctx, "agent-key-replaced", what).await;
        Ok(ReplaceAgentKeyResponse { key })
    }

    async fn remove_agent(
        &self,
        ctx: Context<'_>,
        req: RemoveAgentRequest,
    ) -> Result<RemoveAgentResponse, Status> {
        let name = req.name.clone();
        self.change(move |b| b.remove_agent(&name)).await?;
        self.forget(&req.name).await;
        let what = format!("removed the agent {}", req.name);
        self.changed(&ctx, "agent-removed", what).await;
        Ok(RemoveAgentResponse {})
    }
}
