// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Field names from the Elastic Common Schema used across Wardeon.
//!
//! Decoders write these names, rules read them. A name that is not here may
//! still be used; these exist so the common ones are spelled once.

/// The address a connection or request came from.
pub const SOURCE_IP: &str = "source.ip";
/// The address a connection went to.
pub const DESTINATION_IP: &str = "destination.ip";
/// The account an action was done as.
pub const USER_NAME: &str = "user.name";
/// The host the event was recorded on.
pub const HOST_NAME: &str = "host.name";
/// What happened, in a word: `blocked`, `logged-in`, `file-changed`.
pub const EVENT_ACTION: &str = "event.action";
/// `success` or `failure`.
pub const EVENT_OUTCOME: &str = "event.outcome";
/// The program that wrote the record: `sshd`, `sudo`, `gateon`.
pub const PROCESS_NAME: &str = "process.name";
/// A file the event is about.
pub const FILE_PATH: &str = "file.path";
/// The request path of an HTTP request.
pub const URL_PATH: &str = "url.path";
/// The ID of the detection rule that matched.
pub const RULE_ID: &str = "rule.id";
