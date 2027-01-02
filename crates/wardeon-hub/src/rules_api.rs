// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! `RuleService`: what the hub looks for, changed while it runs.

use std::sync::Arc;
use std::time::Instant;

use kinetio_http::grpc::{Context, Status};
use wardeon_detect::builtin;
use wardeon_detect::ruleset::State;

use crate::access_api::failed;
use crate::accounts::Failed;
use crate::api::{Api, SEARCH_TIME, count, rule};
use crate::events::SearchError;
use crate::proto::wardeon::v1::{
    GetRuleRequest, GetRuleResponse, ReloadRulesRequest, ReloadRulesResponse, RemoveRuleRequest,
    RemoveRuleResponse, RuleService, SetRuleRequest, SetRuleResponse, SwitchRuleRequest,
    SwitchRuleResponse, TryRuleRequest, TryRuleResponse,
};
use crate::rules::{Change, Changed, MAX_HOURS, past};
use crate::state::now;

/// What the event is called that tells of a change.
const CHANGED: &str = "rule-changed";

/// What a rule asks for, kept until somebody has time for it.
enum Asked {
    Write { text: String, id: String, seen: i64 },
    Remove(String),
    Switch(String, bool),
    Reload,
}

/// The rule that is from `origin`.
fn one_of(origin: &str) -> String {
    if origin == builtin::ORIGIN {
        return "the one that came with Wardeon".into();
    }
    format!("the one from {origin}")
}

impl Api {
    /// Changes the rules and waits until the hub goes by them.
    async fn change_rules(&self, ctx: &Context<'_>, asked: Asked) -> Result<Changed, Status> {
        let (shared, who) = (Arc::clone(&self.shared), self.who(ctx));
        let ingest = self.ingest.clone();
        let done = kinetio::spawn_blocking(move || {
            let what = match &asked {
                Asked::Write { text, id, seen } => Change::Write {
                    text,
                    id,
                    seen: *seen,
                },
                Asked::Remove(id) => Change::Remove(id),
                Asked::Switch(id, on) => Change::Switch(id, *on),
                Asked::Reload => Change::Reload,
            };
            let adopt = |rules| ingest.adopt(rules);
            shared.rules.change(&what, &who, now(), adopt)
        });
        done.await.map_err(failed)
    }
}

impl RuleService for Api {
    async fn get_rule(
        &self,
        _ctx: Context<'_>,
        req: GetRuleRequest,
    ) -> Result<GetRuleResponse, Status> {
        let shared = Arc::clone(&self.shared);
        let found = kinetio::spawn_blocking(move || shared.rules.get(&req.id)).await;
        let found = found.map_err(|e| failed(Failed::File(e)))?;
        let found = found.ok_or_else(|| Status::not_found("there is no such rule any more"))?;
        let mut res = GetRuleResponse {
            rule: Some(rule(&found.info)),
            text: found.text,
            followed_by: found.followed_by,
            ..GetRuleResponse::default()
        };
        if let Some(o) = &found.own {
            (res.by, res.changed_unix_nanos) = (o.by.clone(), o.changed);
        }
        if let Some(s) = found.switch {
            (res.switched_by, res.switched_unix_nanos) = (s.by, s.changed);
        }
        Ok(res)
    }

    async fn try_rule(
        &self,
        _ctx: Context<'_>,
        req: TryRuleRequest,
    ) -> Result<TryRuleResponse, Status> {
        if req.hours > MAX_HOURS {
            return Err(Status::invalid_argument(format!(
                "a rule is tried on at most {MAX_HOURS} hours"
            )));
        }
        self.read(move |s| {
            let draft = match s.rules.draft(&req.text, &req.id) {
                Ok(d) => d,
                Err(Failed::Asked(problem)) => {
                    return Ok(TryRuleResponse {
                        problem,
                        ..TryRuleResponse::default()
                    });
                }
                Err(Failed::File(e)) => {
                    return Err(SearchError::Text(format!("the rules cannot be read: {e}")));
                }
            };
            let mut res = TryRuleResponse::default();
            if req.hours > 0 {
                let until = u64::try_from(now()).unwrap_or(0);
                let (times, end) = ((req.hours, until), Instant::now() + SEARCH_TIME);
                let found = past(&s.events, &draft.rules, &draft.id, times, end);
                res = found.map_err(SearchError::Store)?;
            }
            let mut infos = draft.rules.infos().iter();
            res.rule = infos.find(|i| i.id == draft.id).map(rule);
            res.silences = draft.silences;
            Ok(res)
        })
        .await
    }

    async fn set_rule(
        &self,
        ctx: Context<'_>,
        req: SetRuleRequest,
    ) -> Result<SetRuleResponse, Status> {
        let new = req.id.is_empty();
        let asked = Asked::Write {
            text: req.text,
            id: req.id,
            seen: req.changed_unix_nanos,
        };
        let c = self.change_rules(&ctx, asked).await?;
        let did = if new { "wrote" } else { "changed" };
        let mut text = format!("{did} the rule {:?}", c.title);
        if let Some(from) = &c.other {
            text.push_str(&format!(", which takes the place of {}", one_of(from)));
        }
        if c.info.as_ref().is_some_and(|i| i.state == State::Off) {
            text.push_str(". It is off");
        }
        if !c.silences.is_empty() {
            let quiet = c.silences.join("\", \"");
            text.push_str(&format!(". No alert of their own any more: \"{quiet}\""));
        }
        self.changed(&ctx, CHANGED, text).await;
        Ok(SetRuleResponse {
            rule: c.info.as_ref().map(rule),
        })
    }

    async fn remove_rule(
        &self,
        ctx: Context<'_>,
        req: RemoveRuleRequest,
    ) -> Result<RemoveRuleResponse, Status> {
        let c = self.change_rules(&ctx, Asked::Remove(req.id)).await?;
        let again = c.other.map_or_else(String::new, |from| {
            format!("; {} is in its place again", one_of(&from))
        });
        let text = format!("removed the rule {:?}{again}", c.title);
        self.changed(&ctx, CHANGED, text).await;
        Ok(RemoveRuleResponse::default())
    }

    async fn switch_rule(
        &self,
        ctx: Context<'_>,
        req: SwitchRuleRequest,
    ) -> Result<SwitchRuleResponse, Status> {
        let on = if req.on { "on" } else { "off" };
        let c = self.change_rules(&ctx, Asked::Switch(req.id, req.on));
        let text = format!("turned the rule {:?} {on}", c.await?.title);
        self.changed(&ctx, CHANGED, text).await;
        Ok(SwitchRuleResponse::default())
    }

    async fn reload_rules(
        &self,
        ctx: Context<'_>,
        _req: ReloadRulesRequest,
    ) -> Result<ReloadRulesResponse, Status> {
        self.change_rules(&ctx, Asked::Reload).await?;
        let rules = self.shared.rules.now();
        let failed = rules.infos().iter();
        let failed = failed.filter(|i| matches!(i.state, State::Failed(_)));
        let res = ReloadRulesResponse {
            running: count(rules.running()),
            failed: count(failed.count()),
        };
        let text = format!(
            "had the folder of rules read again: {} rules run and {} do not",
            res.running, res.failed
        );
        self.changed(&ctx, CHANGED, text).await;
        Ok(res)
    }
}
