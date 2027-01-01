// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What Windows calls the things in its event logs, and what Wardeon calls
//! them.
//!
//! The agent names the fields of an event by this table, and the hub reads a
//! Sigma rule by the same one, so both always mean the same. What is not in it
//! keeps its own name after [`DATA`].

use crate::ecs;

/// The number of an event in its log. Every event from a log of Windows has
/// it, and none from elsewhere.
pub const RECORD_ID: &str = "winlog.record_id";
/// What the name of a field begins with that has no other name.
pub const DATA: &str = "winlog.event_data.";
/// The part of Windows, or the program, that wrote an event.
pub const PROVIDER: &str = "event.provider";
/// What kind of event it is, a number that its provider chose.
pub const CODE: &str = "event.code";
/// Who the program ran as that wrote the event.
pub const WRITTEN_BY: &str = "winlog.user.identifier";

/// The name for what Windows calls `name`, if it has one of its own. An event
/// about a group has the group's name and number where others have the
/// account's: see [`of_group`].
#[must_use]
pub fn field(name: &str) -> Option<&'static str> {
    Some(match name {
        "TargetUserName" | "User" | "DetectionUser" => ecs::USER_NAME,
        "TargetDomainName" => ecs::USER_DOMAIN,
        "TargetUserSid" | "TargetSid" => ecs::USER_ID,
        "IpAddress" | "SourceIp" | "SourceAddress" | "ClientAddress" | "Address" => ecs::SOURCE_IP,
        "IpPort" | "SourcePort" => ecs::SOURCE_PORT,
        "DestinationIp" | "DestAddress" => ecs::DESTINATION_IP,
        "DestinationPort" | "DestPort" => ecs::DESTINATION_PORT,
        "DestinationHostname" => ecs::DESTINATION_DOMAIN,
        "Image" | "NewProcessName" | "ProcessName" => ecs::PROCESS_EXECUTABLE,
        "ProcessId" | "NewProcessId" => ecs::PROCESS_PID,
        "CommandLine" => ecs::PROCESS_COMMAND_LINE,
        "CurrentDirectory" => ecs::PROCESS_WORKING_DIRECTORY,
        "ParentImage" | "ParentProcessName" => ecs::PARENT_EXECUTABLE,
        "ParentProcessId" => ecs::PARENT_PID,
        "ParentCommandLine" => ecs::PARENT_COMMAND_LINE,
        "ServiceName" => ecs::SERVICE_NAME,
        "TargetFilename" => ecs::FILE_PATH,
        "TargetObject" => ecs::REGISTRY_PATH,
        "Details" => ecs::REGISTRY_VALUE,
        "QueryName" => ecs::DNS_QUESTION,
        _ => return None,
    })
}

/// The name for the same of a group, where an event about one has it.
#[must_use]
pub fn of_group(name: &str) -> Option<&'static str> {
    match name {
        "TargetUserName" => Some(ecs::GROUP_NAME),
        "TargetDomainName" => Some(ecs::GROUP_DOMAIN),
        "TargetSid" => Some(ecs::GROUP_ID),
        _ => None,
    }
}
