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
/// The country the first is in, in two capital letters.
pub const SOURCE_COUNTRY: &str = "source.geo.country_iso_code";
/// The same of where it went.
pub const DESTINATION_COUNTRY: &str = "destination.geo.country_iso_code";
/// The account an action was done as.
pub const USER_NAME: &str = "user.name";
/// The Windows domain, or the host, that knows the account.
pub const USER_DOMAIN: &str = "user.domain";
/// The number the system knows the account by.
pub const USER_ID: &str = "user.id";
/// The sender of the event, as the hub knows it.
pub const AGENT_NAME: &str = "agent.name";
/// The host the event was recorded on.
pub const HOST_NAME: &str = "host.name";
/// What happened, in a word: `blocked`, `logged-in`, `file-changed`.
pub const EVENT_ACTION: &str = "event.action";
/// `success` or `failure`.
pub const EVENT_OUTCOME: &str = "event.outcome";
/// What kind of thing it is about: `network`, `authentication`,
/// `configuration`, `intrusion_detection`, `malware` or `web`.
pub const EVENT_CATEGORY: &str = "event.category";
/// Of something that passed a firewall, `allowed`, and else `denied`.
pub const EVENT_TYPE: &str = "event.type";
/// What the program that wrote the record calls this kind of it.
pub const EVENT_CODE: &str = "event.code";
/// What the event is from, such as the service of a cloud that was called.
pub const EVENT_PROVIDER: &str = "event.provider";
/// What its log calls this event alone.
pub const EVENT_ID: &str = "event.id";
/// How bad it is for who wrote it, in a number of theirs.
pub const EVENT_SEVERITY: &str = "event.severity";
/// Why something did not work, in the words of who wrote it.
pub const ERROR_CODE: &str = "error.code";
/// The same in a sentence.
pub const ERROR_MESSAGE: &str = "error.message";
/// The account in a cloud it happened in.
pub const CLOUD_ACCOUNT: &str = "cloud.account.id";
/// Where the cloud runs that, such as `eu-west-1`.
pub const CLOUD_REGION: &str = "cloud.region";
/// The virtual machine it is about.
pub const CLOUD_INSTANCE: &str = "cloud.instance.id";
/// What the rule that found it is for.
pub const RULE_DESCRIPTION: &str = "rule.description";
/// The program that wrote the record: `sshd`, `sudo`, `gateon`.
pub const PROCESS_NAME: &str = "process.name";
/// A file the event is about.
pub const FILE_PATH: &str = "file.path";
/// The request path of an HTTP request.
pub const URL_PATH: &str = "url.path";
/// The ID of the rule of a firewall that matched.
pub const RULE_ID: &str = "rule.id";
/// The name of that rule.
pub const RULE_NAME: &str = "rule.name";
/// What kind of thing that rule finds, in the words of whoever wrote it.
pub const RULE_CATEGORY: &str = "rule.category";
/// What a device found in what passed it: an attack or a virus, by name.
pub const THREAT_NAME: &str = "threat.name";
/// The list of bad addresses, names and files that something in the event is
/// on. The hub says so.
pub const THREAT_LIST: &str = "threat.feed.name";
/// Which field of the event that is.
pub const THREAT_FIELD: &str = "threat.enrichments.matched.field";
/// What is in that field.
pub const THREAT_VALUE: &str = "threat.enrichments.matched.atomic";
/// The SHA-256 of a file.
pub const FILE_SHA256: &str = "file.hash.sha256";
/// A file by its name alone.
pub const FILE_NAME: &str = "file.name";
/// `tcp`, `udp`, `icmp` and so on.
pub const NETWORK_TRANSPORT: &str = "network.transport";
/// What was spoken over that: `https`, `ssh`.
pub const NETWORK_PROTOCOL: &str = "network.protocol";
/// The application a firewall saw in it.
pub const NETWORK_APPLICATION: &str = "network.application";
/// Bytes of a connection, both ways.
pub const NETWORK_BYTES: &str = "network.bytes";
/// Bytes sent by who began it.
pub const SOURCE_BYTES: &str = "source.bytes";
/// Bytes sent back.
pub const DESTINATION_BYTES: &str = "destination.bytes";
/// The interface of a firewall something came in by.
pub const INGRESS: &str = "observer.ingress.interface.name";
/// The address of whoever sent a log line over the network.
pub const LOG_SOURCE_ADDRESS: &str = "log.source.address";
/// The one it went out by.
pub const EGRESS: &str = "observer.egress.interface.name";
/// The number of the interface something came in by, where no name is said.
pub const INGRESS_ID: &str = "observer.ingress.interface.id";
/// The one it went out by.
pub const EGRESS_ID: &str = "observer.egress.interface.id";
/// How long something took, in nanoseconds.
pub const EVENT_DURATION: &str = "event.duration";
/// What the device calls itself, where the host has another name.
pub const OBSERVER_NAME: &str = "observer.name";
/// Who made the device.
pub const OBSERVER_VENDOR: &str = "observer.vendor";
/// What they call it.
pub const OBSERVER_PRODUCT: &str = "observer.product";
/// The port a connection or request came from.
pub const SOURCE_PORT: &str = "source.port";
/// The port a connection went to.
pub const DESTINATION_PORT: &str = "destination.port";
/// The name of the host a connection went to.
pub const DESTINATION_DOMAIN: &str = "destination.domain";
/// The name that was asked of the DNS.
pub const DNS_QUESTION: &str = "dns.question.name";
/// The account an action was done as, where that differs from who did it:
/// the account `sudo` or `su` switched to.
pub const USER_EFFECTIVE_NAME: &str = "user.effective.name";
/// The group an action is about.
pub const GROUP_NAME: &str = "group.name";
/// The Windows domain, or the host, that knows the group.
pub const GROUP_DOMAIN: &str = "group.domain";
/// The number the system knows the group by.
pub const GROUP_ID: &str = "group.id";
/// A program's process ID.
pub const PROCESS_PID: &str = "process.pid";
/// A program's file.
pub const PROCESS_EXECUTABLE: &str = "process.executable";
/// A program with its arguments.
pub const PROCESS_COMMAND_LINE: &str = "process.command_line";
/// What a program said of itself when it ended.
pub const PROCESS_EXIT_CODE: &str = "process.exit_code";
/// The directory a program ran in.
pub const PROCESS_WORKING_DIRECTORY: &str = "process.working_directory";
/// The file of the program that started another.
pub const PARENT_EXECUTABLE: &str = "process.parent.executable";
/// That program with its arguments.
pub const PARENT_COMMAND_LINE: &str = "process.parent.command_line";
/// Its process ID.
pub const PARENT_PID: &str = "process.parent.pid";
/// A service, as the system knows it.
pub const SERVICE_NAME: &str = "service.name";
/// The container that wrote it, or that something happened to.
pub const CONTAINER_NAME: &str = "container.name";
/// The number it has, which nobody chose.
pub const CONTAINER_ID: &str = "container.id";
/// The image it was made from.
pub const CONTAINER_IMAGE: &str = "container.image.name";
/// Whether it may do all that its host may.
pub const CONTAINER_PRIVILEGED: &str = "container.security_context.privileged";
/// The part of a program that wrote it, as the program calls it.
pub const LOG_LOGGER: &str = "log.logger";
/// A value in the registry of Windows, with its whole path.
pub const REGISTRY_PATH: &str = "registry.path";
/// What was put there.
pub const REGISTRY_VALUE: &str = "registry.data.strings";
/// The method of an HTTP request.
pub const HTTP_METHOD: &str = "http.request.method";
/// The page an HTTP request says it came from.
pub const HTTP_REFERRER: &str = "http.request.referrer";
/// The status an HTTP request was answered with.
pub const HTTP_STATUS: &str = "http.response.status_code";
/// The size of the answer to an HTTP request.
pub const HTTP_BYTES: &str = "http.response.body.bytes";
/// The host in a request.
pub const URL_DOMAIN: &str = "url.domain";
/// The request target of an HTTP request, as it was sent.
pub const URL_ORIGINAL: &str = "url.original";
/// What follows the `?` in a request target.
pub const URL_QUERY: &str = "url.query";
/// What an HTTP client says it is.
pub const USER_AGENT: &str = "user_agent.original";
