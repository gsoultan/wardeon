// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What the events are called that the hub makes of NetFlow and IPFIX, which
//! are numbers and no lines, so that there is nothing to decode here.

pub use super::words::transport;

/// The source of an event about one connection, or one way of it.
pub const NETFLOW: &str = "netflow";
/// How many packets went there.
pub const SOURCE_PACKETS: &str = "source.packets";
/// How many came back.
pub const DESTINATION_PACKETS: &str = "destination.packets";
/// The flags of TCP that were seen, such as `SYN ACK`.
pub const FLAGS: &str = "netflow.tcp_flags";
/// `true` if it is the way back: whoever is its source was asked. Left out
/// otherwise.
pub const REPLY: &str = "netflow.reply";
/// Of so many packets the device looked at one.
pub const SAMPLING: &str = "netflow.sampling";
