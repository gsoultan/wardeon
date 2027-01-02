// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Sigma rules, read from YAML into a tree of tests.
//!
//! Detection rules and the `event_count`, `value_count`, `temporal` and
//! `temporal_ordered` correlations. Anything this hub cannot run (a log
//! source no agent collects, a modifier not built yet) is an error naming
//! it, so a rule is either running as written or shown as not running.

use std::fmt;
use std::net::IpAddr;
use std::ops::Range;

use wardeon_core::{Severity, audit, ecs, source};

use crate::decode;
use crate::network::cidr;
use crate::pattern::{Part, Pattern};
use crate::windows::{self, Named};
use crate::yaml::{self, Kind, Node};

/// The largest rule file, in bytes.
pub const MAX_FILE_BYTES: usize = 256 * 1024;
/// The most tests (field and value pairs) one rule may hold.
const MAX_TESTS: usize = 4_000;
/// The deepest nesting of a condition, which bounds the matcher's stack.
const MAX_DEPTH: usize = 24;
/// The most times one test step may repeat.
const MAX_REPEAT: u64 = 2_000;
/// The most events or distinct values a correlation may wait for.
pub const MAX_COUNT: u64 = 1_000;
/// The longest time a correlation may span: 7 days.
const MAX_SPAN_SECS: u64 = 7 * 24 * 3600;
/// The most rules a temporal correlation may join.
pub const MAX_JOINED: usize = 8;
/// The most fields a correlation or an alert may be grouped by.
pub const MAX_GROUP_BY: usize = 6;

/// What part of an event a test reads.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Field {
    /// Sigma's keywords: the message and every field.
    Any,
    /// The message.
    Message,
    /// What wrote the event.
    Source,
    /// The event's severity, as its lower-case name.
    Severity,
    /// The field with this name.
    Named(String),
}

impl fmt::Display for Field {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Field::Any => "any field",
            Field::Message => "message",
            Field::Source => "source",
            Field::Severity => "log.level",
            Field::Named(n) => n,
        })
    }
}

/// How a number must compare.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Order {
    /// Less than.
    Lt,
    /// At most.
    Le,
    /// Greater than.
    Gt,
    /// At least.
    Ge,
}

/// What a test asks of its field's value.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Check {
    /// It matches this text.
    Text(Pattern),
    /// It matches this regular expression.
    Regex(String),
    /// It is an address in this network.
    Cidr(IpAddr, u8),
    /// It is a number that compares so. The number is kept as written.
    Compare(Order, String),
    /// The field is there.
    Exists,
}

impl fmt::Display for Check {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Check::Text(p) => p.fmt(f),
            Check::Regex(r) => write!(f, "matches /{r}/"),
            Check::Cidr(a, n) => write!(f, "is in {a}/{n}"),
            Check::Compare(o, n) => {
                let o = match o {
                    Order::Lt => "<",
                    Order::Le => "<=",
                    Order::Gt => ">",
                    Order::Ge => ">=",
                };
                write!(f, "{o} {n}")
            }
            Check::Exists => f.write_str("is present"),
        }
    }
}

/// A rule's condition, with its selections put in place.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Expr {
    /// Every one of these. Empty is true.
    And(Vec<Expr>),
    /// At least one of these. Empty is false.
    Or(Vec<Expr>),
    /// Not this.
    Not(Box<Expr>),
    /// One test.
    Test(Field, Check),
}

/// How a correlation counts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Counting {
    /// At least this many events.
    Events(u32),
    /// At least this many different values of a field.
    Values(u32, Field),
    /// Every rule matched, in any order.
    Together,
    /// Every rule matched, in the order given.
    InOrder,
}

/// A rule over other rules' matches.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Correlation {
    /// The rules it follows, by id or name.
    pub rules: Vec<String>,
    /// Matches are counted apart for each combination of these.
    pub group_by: Vec<Field>,
    /// The time they must fall within.
    pub span_nanos: i64,
    /// How they are counted.
    pub counting: Counting,
    /// Whether the rules it follows also raise alerts of their own.
    pub generate: bool,
}

/// What makes a rule match.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Body {
    /// One event.
    Event(Expr),
    /// Several matches of other rules.
    Correlation(Correlation),
}

/// One event of a rule's own test.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Step {
    /// What wrote it.
    pub source: String,
    /// Its message.
    pub message: String,
    /// Its fields.
    pub fields: Vec<(String, String)>,
    /// Its severity.
    pub severity: Severity,
    /// The same as Windows writes it, in place of all of those.
    pub windows: Option<String>,
    /// The same as Linux's audit service writes it, in lines.
    pub audit: Option<String>,
    /// How many times it happens; `{n}` in its text counts them from 1.
    pub repeat: u32,
    /// The time between one and the next.
    pub every_nanos: i64,
}

/// One case of a rule's own test: events in order.
pub type Case = Vec<Step>;

/// A rule as its author wrote it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    /// The rule's id, usually a UUID.
    pub id: String,
    /// The name correlations may refer to it by.
    pub name: String,
    /// What it detects, in a line.
    pub title: String,
    /// The same at length.
    pub description: String,
    /// How urgent a match is.
    pub level: Severity,
    /// Tags such as `attack.t1110`.
    pub tags: Vec<String>,
    /// What else may cause a match.
    pub false_positives: Vec<String>,
    /// What makes it match.
    pub body: Body,
    /// What its alerts are grouped by, if the rule says.
    pub group_by: Option<Vec<Field>>,
    /// Off if the author turned it off.
    pub enabled: bool,
    /// Cases that must match.
    pub attack: Vec<Case>,
    /// Cases that must not.
    pub benign: Vec<Case>,
}

/// Why a rule cannot be read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    /// The line, from 1, or 0 if it is about the rule as a whole.
    pub line: u32,
    /// What is wrong, worded for whoever wrote the rule.
    pub what: String,
    /// The rule's id and title, if they could be read.
    pub id: String,
    /// The rule's title, if it could be read.
    pub title: String,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.line > 0 {
            write!(f, "line {}: ", self.line)?;
        }
        f.write_str(&self.what)
    }
}

impl std::error::Error for Error {}

type Res<T> = Result<T, yaml::Error>;

fn err<T>(line: u32, what: impl Into<String>) -> Res<T> {
    Err(yaml::Error {
        line,
        what: what.into(),
    })
}

/// Reads every rule in a file: one result per document, so a mistake in one
/// rule does not take the others with it.
pub fn parse(text: &str) -> Vec<Result<Rule, Error>> {
    parse_at(text).into_iter().map(|(r, _)| r).collect()
}

/// The same, each with where its document is in `text`.
pub fn parse_at(text: &str) -> Vec<(Result<Rule, Error>, Range<usize>)> {
    let whole = |e: yaml::Error| {
        let e = Error {
            line: e.line,
            what: e.what,
            id: String::new(),
            title: String::new(),
        };
        vec![(Err(e), 0..text.len())]
    };
    if text.len() > MAX_FILE_BYTES {
        return whole(yaml::Error {
            line: 0,
            what: format!("the file is larger than {MAX_FILE_BYTES} bytes"),
        });
    }
    match yaml::parse_at(text) {
        Err(e) => whole(e),
        Ok(docs) => docs
            .into_iter()
            .map(|(d, at)| {
                let read = rule(&d).map_err(|e| Error {
                    line: e.line,
                    what: e.what,
                    id: string(&d, "id").unwrap_or_default(),
                    title: string(&d, "title").unwrap_or_default(),
                });
                (read, at)
            })
            .collect(),
    }
}

/// The text under `key`, or empty.
fn string(n: &Node, key: &str) -> Res<String> {
    match n.get(key) {
        None => Ok(String::new()),
        Some(v) => match &v.kind {
            Kind::Null => Ok(String::new()),
            Kind::Scalar(s) => Ok(s.trim().to_owned()),
            _ => err(v.line, format!("`{key}` must be text")),
        },
    }
}

/// The texts under `key`: a list, or one.
fn strings(n: &Node, key: &str) -> Res<Vec<String>> {
    let Some(v) = n.get(key) else {
        return Ok(Vec::new());
    };
    match &v.kind {
        Kind::Null => Ok(Vec::new()),
        Kind::Scalar(s) => Ok(vec![s.clone()]),
        Kind::Seq(items) => items
            .iter()
            .map(|i| match i.text() {
                Some(t) => Ok(t.to_owned()),
                None => err(i.line, format!("`{key}` must be a list of texts")),
            })
            .collect(),
        Kind::Map(_) => err(v.line, format!("`{key}` must be text or a list of texts")),
    }
}

fn entries(n: &Node) -> Res<&[(String, Node)]> {
    match &n.kind {
        Kind::Map(m) => Ok(m),
        _ => err(n.line, "expected `name: value` entries here"),
    }
}

fn boolean(n: &Node) -> Res<bool> {
    match n.text() {
        Some("true" | "True" | "yes") => Ok(true),
        Some("false" | "False" | "no") => Ok(false),
        _ => err(n.line, "expected true or false"),
    }
}

fn rule(d: &Node) -> Res<Rule> {
    entries(d)?;
    let title = string(d, "title")?;
    if title.is_empty() {
        return err(d.line, "the rule has no `title`");
    }
    let id = string(d, "id")?;
    if id.is_empty() {
        return err(d.line, "the rule has no `id`");
    }
    let level = match string(d, "level")?.as_str() {
        "informational" => Severity::Info,
        "low" => Severity::Low,
        "" | "medium" => Severity::Medium,
        "high" => Severity::High,
        "critical" => Severity::Critical,
        other => return err(d.line, format!("`{other}` is not a Sigma level")),
    };
    let body = match (d.get("detection"), d.get("correlation")) {
        (Some(det), None) => {
            let mut all = source_tests(d)?;
            let mut budget = MAX_TESTS;
            let names = names(d)?;
            all.push(detection(det, &mut budget, names)?);
            let e = Expr::And(all);
            if depth(&e) > MAX_DEPTH {
                return err(det.line, "the condition is nested too deeply");
            }
            Body::Event(e)
        }
        (None, Some(c)) => Body::Correlation(correlation(c, d)?),
        _ => {
            return err(
                d.line,
                "a rule needs either `detection` or `correlation`, not both",
            );
        }
    };
    let mut r = Rule {
        name: string(d, "name")?,
        description: string(d, "description")?,
        tags: strings(d, "tags")?,
        false_positives: strings(d, "falsepositives")?,
        id,
        title,
        level,
        body,
        group_by: None,
        enabled: true,
        attack: Vec::new(),
        benign: Vec::new(),
    };
    if let Some(w) = d.get("wardeon") {
        extras(w, &mut r)?;
    }
    Ok(r)
}

/// Reads the `wardeon:` part: what Sigma has no place for.
fn extras(w: &Node, r: &mut Rule) -> Res<()> {
    for (k, v) in entries(w)? {
        match k.as_str() {
            "enabled" => r.enabled = boolean(v)?,
            "group-by" => r.group_by = Some(group_by(w)?),
            "tests" => {
                for (k, v) in entries(v)? {
                    match k.as_str() {
                        "attack" => r.attack = cases(v)?,
                        "benign" => r.benign = cases(v)?,
                        _ => return err(v.line, "tests are `attack` or `benign`"),
                    }
                }
            }
            _ => return err(v.line, format!("`{k}` is not a Wardeon setting")),
        }
    }
    Ok(())
}

fn group_by(n: &Node) -> Res<Vec<Field>> {
    let names = strings(n, "group-by")?;
    if names.len() > MAX_GROUP_BY {
        return err(n.line, format!("at most {MAX_GROUP_BY} fields to group by"));
    }
    Ok(names.iter().map(|n| counted(n)).collect())
}

fn cases(n: &Node) -> Res<Vec<Case>> {
    let Kind::Seq(items) = &n.kind else {
        return err(n.line, "expected a list of cases");
    };
    items
        .iter()
        .map(|i| match i.get("events") {
            Some(e) => match &e.kind {
                Kind::Seq(steps) => steps.iter().map(step).collect(),
                _ => err(e.line, "`events` must be a list"),
            },
            None => Ok(vec![step(i)?]),
        })
        .collect()
}

fn step(n: &Node) -> Res<Step> {
    let mut s = Step {
        source: String::new(),
        message: String::new(),
        fields: Vec::new(),
        severity: Severity::Info,
        windows: None,
        audit: None,
        repeat: 1,
        every_nanos: 1_000_000_000,
    };
    for (k, v) in entries(n)? {
        match k.as_str() {
            "source" => s.source = v.text().unwrap_or_default().to_owned(),
            "message" => s.message = v.text().unwrap_or_default().to_owned(),
            "windows" => s.windows = Some(windows::written(entries(v)?)),
            // The byte before the names it adds is no text.
            "audit" => s.audit = v.text().map(|t| t.replace('␝', "\u{1d}")),
            "severity" => {
                let Some(level) = v.text().and_then(Severity::parse) else {
                    return err(v.line, "not a severity");
                };
                s.severity = level;
            }
            "fields" => {
                for (name, value) in entries(v)? {
                    let text = value.text().unwrap_or_default().to_owned();
                    s.fields.push((name.clone(), text));
                }
            }
            "repeat" => match v.text().and_then(|t| t.parse::<u64>().ok()) {
                Some(n) if (1..=MAX_REPEAT).contains(&n) => {
                    s.repeat = u32::try_from(n).unwrap_or(1);
                }
                _ => return err(v.line, format!("`repeat` must be from 1 to {MAX_REPEAT}")),
            },
            "every" => s.every_nanos = span(v)?,
            _ => {
                return err(v.line, format!("`{k}` is not part of a test event"));
            }
        }
    }
    Ok(s)
}

/// A Sigma time span such as `30s`, `5m`, `2h` or `1d`.
fn span(n: &Node) -> Res<i64> {
    let bad = || {
        err(
            n.line,
            "expected a time such as `30s`, `5m`, `2h` or `1d`, up to 7 days",
        )
    };
    let Some(t) = n.text() else { return bad() };
    let unit = match t.as_bytes().last() {
        Some(b's') => 1,
        Some(b'm') => 60,
        Some(b'h') => 3600,
        Some(b'd') => 24 * 3600,
        _ => return bad(),
    };
    let number = t.get(..t.len() - 1).and_then(|t| t.parse::<u64>().ok());
    match number.and_then(|n| n.checked_mul(unit)) {
        Some(secs) if (1..=MAX_SPAN_SECS).contains(&secs) => {
            Ok(i64::try_from(secs).unwrap_or(1) * 1_000_000_000)
        }
        _ => bad(),
    }
}

/// The programs whose records Linux writes to its authentication log.
const AUTH: &[&str] = &[
    "sshd",
    "sudo",
    "su",
    "login",
    "systemd-logind",
    "useradd",
    "userdel",
    "usermod",
    "groupadd",
    "gpasswd",
    "passwd",
    "chpasswd",
    "polkitd",
    "pkexec",
    "doas",
];

fn source_is(names: &[&str]) -> Expr {
    either(Field::Source, names)
}

/// `field` has one of these `texts`, as they are.
pub(crate) fn either(field: Field, texts: &[&str]) -> Expr {
    any_of(
        &field,
        texts.iter().map(|t| vec![Part::Text((*t).to_owned())]),
    )
}

/// The same of the field called `name`.
pub(crate) fn is(name: &str, texts: &[&str]) -> Expr {
    either(Field::Named(name.to_owned()), texts)
}

/// The field called `name` begins with one of `patterns`, as Sigma writes
/// them.
pub(crate) fn starts(name: &str, patterns: &[&str]) -> Expr {
    let parts = patterns.iter().map(|t| {
        let mut parts = Pattern::split(t);
        parts.push(Part::Any);
        parts
    });
    any_of(&Field::Named(name.to_owned()), parts)
}

fn any_of(field: &Field, patterns: impl Iterator<Item = Vec<Part>>) -> Expr {
    Expr::Or(
        patterns
            .filter_map(|parts| Pattern::new(parts, false).ok().flatten())
            .map(|p| Expr::Test(field.clone(), Check::Text(p)))
            .collect(),
    )
}

/// Whose names for things a rule uses.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Names {
    /// Those of Sigma, or of our own events.
    Usual,
    Windows,
    /// Those in the records of Linux's audit.
    Audit,
    /// Those of Zeek's logs.
    Zeek,
    /// Those of this log of a cloud.
    Cloud(&'static str),
}

/// The logs of clouds by their product and service. Without a service it is
/// the first.
const CLOUDS: &[(&str, &str, &str)] = &[
    ("aws", "cloudtrail", decode::CLOUDTRAIL),
    ("aws", "guardduty", decode::GUARDDUTY),
];

/// The source of a cloud's log.
fn cloud(product: &str, service: &str) -> Option<&'static str> {
    let is = |a: &str, b: &str| a.eq_ignore_ascii_case(b);
    let mut all = CLOUDS.iter().filter(|(p, ..)| is(p, product));
    all.find(|(_, s, _)| service.is_empty() || is(s, service))
        .map(|(.., source)| *source)
}

fn names(d: &Node) -> Res<Names> {
    let of = |name| {
        d.get("logsource")
            .map_or(Ok(String::new()), |l| string(l, name))
    };
    let (product, service) = (of("product")?, of("service")?);
    Ok(if product.eq_ignore_ascii_case("windows") {
        Names::Windows
    } else if let Some(log) = cloud(&product, &service) {
        Names::Cloud(log)
    } else if product.eq_ignore_ascii_case(decode::ZEEK) {
        Names::Zeek
    } else if service.eq_ignore_ascii_case(source::AUDIT) {
        Names::Audit
    } else {
        Names::Usual
    })
}

/// What `name` in the records of Linux's audit is in an event.
fn audited(name: &str) -> Named {
    let of = |n: &str| Field::Named(n.to_owned());
    let own = || of(&format!("{}{name}", audit::DATA));
    Named::One(match name {
        "type" => of(audit::TYPE),
        "SYSCALL" => of("auditd.data.syscall"),
        "exe" => of(ecs::PROCESS_EXECUTABLE),
        "comm" => of(ecs::PROCESS_NAME),
        "cwd" => of(ecs::PROCESS_WORKING_DIRECTORY),
        "pid" => of(ecs::PROCESS_PID),
        "ppid" => of(ecs::PARENT_PID),
        "uid" | "euid" => of(ecs::USER_ID),
        "auid" => of(audit::LOGIN_ID),
        "acct" => of(ecs::USER_NAME),
        "addr" => of(ecs::SOURCE_IP),
        "cmd" => of(ecs::PROCESS_COMMAND_LINE),
        // Of a command it is the same as its line.
        "proctitle" => {
            let line = of(ecs::PROCESS_COMMAND_LINE);
            return Named::Either(line, of("process.title"));
        }
        // A file, or what was run or loaded.
        "name" => return Named::Either(of(ecs::FILE_PATH), own()),
        _ if name.contains('.') => of(name),
        _ => match field(name) {
            Field::Named(n) if n == name => own(),
            known => known,
        },
    })
}

/// What `name` in this log of a cloud is in an event.
fn of_cloud(log: &str, name: &str) -> Named {
    let of = |n: &str| Field::Named(n.to_owned());
    match name {
        // A service of the cloud itself has a name there, and no address.
        "sourceIPAddress" => Named::Either(of(ecs::SOURCE_IP), of(name)),
        "title" if log == decode::GUARDDUTY => Named::One(Field::Message),
        _ => Named::One(of(decode::cloud::known(log, name).unwrap_or(name))),
    }
}

/// What `name` in Zeek's logs is in an event. Some are kept by another name
/// from one of them only.
fn seen_by_zeek(name: &str) -> Named {
    let of = |n: &str| Field::Named(n.to_owned());
    Named::One(match name {
        "id.orig_h" | "src" => of(ecs::SOURCE_IP),
        "id.orig_p" => of(ecs::SOURCE_PORT),
        "id.resp_h" | "dst" => of(ecs::DESTINATION_IP),
        "id.resp_p" => of(ecs::DESTINATION_PORT),
        "proto" => of(ecs::NETWORK_TRANSPORT),
        "query" => of(ecs::DNS_QUESTION),
        "method" => of(ecs::HTTP_METHOD),
        "status_code" => of(ecs::HTTP_STATUS),
        "uri" => of(ecs::URL_ORIGINAL),
        "user_agent" => of(ecs::USER_AGENT),
        "referrer" => of(ecs::HTTP_REFERRER),
        "user" | "username" => of(ecs::USER_NAME),
        "response_body_len" => of(ecs::HTTP_BYTES),
        "note" => of(ecs::RULE_NAME),
        "msg" => Field::Message,
        "orig_bytes" => of(ecs::SOURCE_BYTES),
        "resp_bytes" => of(ecs::DESTINATION_BYTES),
        "server_name" => of(ecs::DESTINATION_DOMAIN),
        "filename" => of(ecs::FILE_NAME),
        "sha256" => of(ecs::FILE_SHA256),
        "name" => return Named::Either(of(ecs::FILE_NAME), of("name")),
        "host" => return Named::Either(of(ecs::URL_DOMAIN), of("host")),
        "service" => return Named::Either(of(ecs::NETWORK_PROTOCOL), of("service")),
        _ => field(name),
    })
}

/// The makers of devices as Sigma names them, and the sources their lines
/// get.
const DEVICES: &[(&[&str], &[&str])] = &[
    (&["cisco"], &[decode::ASA, decode::IOS]),
    (&["fortigate", "fortios", "fortinet"], &[decode::FORTIGATE]),
    (&["paloalto"], &[decode::PALO_ALTO]),
    (&["sophos"], &[decode::SOPHOS]),
    (&["sonicwall"], &[decode::SONICWALL]),
    (&["mikrotik"], &[decode::MIKROTIK]),
    (&["ubiquiti", "unifi"], &[decode::UNIFI]),
    (&["juniper"], &[decode::JUNOS]),
    (&["pfsense", "opnsense"], &["filterlog"]),
    // What others say of themselves in a format made for it.
    (&["cef"], &[decode::CEF]),
];

/// The same of what listens on a network and knows attacks in it.
const SENSORS: &[(&[&str], &[&str])] = &[
    (&["suricata"], &[decode::SURICATA]),
    (&["snort"], &[decode::SNORT]),
];

/// The sources of `product` if that is a device or a sensor. Of its services
/// only Cisco's are told apart: one line of any other holds all there is.
fn devices(product: &str, service: &str) -> Option<Vec<&'static str>> {
    let mut all = DEVICES.iter().chain(SENSORS);
    let (_, sources) = all.find(|(names, _)| names.contains(&product))?;
    Some(match (product, service) {
        ("cisco", "asa" | "pix" | "ftd") => vec![decode::ASA],
        ("cisco", "ios" | "bgp" | "ldp") => vec![decode::IOS],
        _ => sources.to_vec(),
    })
}

/// A firewall let it through, or did not.
fn passed_or_not() -> Expr {
    is(ecs::EVENT_TYPE, &["allowed", "denied"])
}

/// What any of `makers` wrote.
fn from_any(makers: &[(&[&str], &[&str])]) -> Expr {
    let all = makers.iter().flat_map(|(_, sources)| *sources);
    source_is(&all.copied().collect::<Vec<_>>())
}

/// The `logsource`, as tests on what wrote the event.
fn source_tests(d: &Node) -> Res<Vec<Expr>> {
    let Some(l) = d.get("logsource") else {
        return err(d.line, "the rule has no `logsource`");
    };
    for (k, v) in entries(l)? {
        if !matches!(
            k.as_str(),
            "product" | "service" | "category" | "definition"
        ) {
            return err(v.line, format!("`{k}` is not part of a log source"));
        }
    }
    let product = string(l, "product")?.to_ascii_lowercase();
    let service = string(l, "service")?.to_ascii_lowercase();
    let category = string(l, "category")?.to_ascii_lowercase();
    let mut tests = Vec::new();
    match product.as_str() {
        "" | "linux" => {}
        "gateon" => {
            tests.push(match service.as_str() {
                "" => source_is(&["gateon.waf", "gateon.correlation"]),
                "waf" => source_is(&["gateon.waf"]),
                "correlation" => source_is(&["gateon.correlation"]),
                _ => return err(l.line, format!("Gateon has no `{service}` log")),
            });
            return Ok(tests);
        }
        "wardeon" => {
            tests.push(match service.as_str() {
                "hub" => source_is(&[source::HUB]),
                "integrity" => source_is(&[source::INTEGRITY]),
                "inventory" => source_is(&[source::INVENTORY]),
                "vulnerability" => source_is(&[source::VULNERABILITY]),
                "configuration" => source_is(&[source::CONFIGURATION]),
                _ => {
                    let text = "for Wardeon's own events the service is `hub`, `integrity`, \
                                `inventory`, `vulnerability` or `configuration`";
                    return err(l.line, text);
                }
            });
            return Ok(tests);
        }
        "docker" => {
            tests.push(source_is(&[source::DOCKER]));
            if service.is_empty() && category.is_empty() {
                return Ok(tests);
            }
            return err(
                l.line,
                "what Docker does is one log, without services or categories",
            );
        }
        decode::NETFLOW => {
            tests.push(source_is(&[decode::NETFLOW]));
            if service.is_empty() && category.is_empty() {
                return Ok(tests);
            }
            return err(l.line, "NetFlow is one log, without services or categories");
        }
        p if CLOUDS.iter().any(|(cloud, ..)| *cloud == p) => {
            let Some(log) = cloud(p, &service) else {
                return err(l.line, format!("`{service}` is no log of `{p}` this knows"));
            };
            tests.push(source_is(&[log]));
            if category.is_empty() {
                return Ok(tests);
            }
            return err(l.line, "what a cloud writes has services, not categories");
        }
        decode::ZEEK => {
            tests.push(source_is(&[decode::ZEEK]));
            if !category.is_empty() {
                return err(l.line, "what Zeek writes has services, not categories");
            }
            if !service.is_empty() {
                if !decode::zeek::is_log(&service) {
                    return err(l.line, format!("`{service}` is no log of Zeek's"));
                }
                tests.push(is(decode::zeek::LOG, &[&format!("zeek.{service}")]));
            }
            return Ok(tests);
        }
        p if devices(p, &service).is_some() => {
            tests.push(source_is(&devices(p, &service).unwrap_or_default()));
            match category.as_str() {
                "" => {}
                "firewall" => tests.push(passed_or_not()),
                other => {
                    let text = format!("`{other}` is not a category of what `{p}` devices send");
                    return err(l.line, text);
                }
            }
            return Ok(tests);
        }
        "windows" => {
            tests.push(windows::sources(&service, &category).or_else(|what| err(l.line, what))?);
            return Ok(tests);
        }
        other => {
            return err(
                l.line,
                format!("no agent collects `{other}` logs yet, so this rule cannot run"),
            );
        }
    }
    match category.as_str() {
        "" => {}
        "process_creation" => {
            tests.push(Expr::Test(
                Field::Named(ecs::PROCESS_COMMAND_LINE.to_owned()),
                Check::Exists,
            ));
            if product == "linux" {
                tests.push(Expr::Not(Box::new(windows::is_windows())));
            }
        }
        "network_connection" if product == "linux" => tests.extend([
            source_is(&[source::AUDIT]),
            is(ecs::EVENT_ACTION, &["connected"]),
        ]),
        // What the agent tells of the files it checks.
        "file_event" if product == "linux" => tests.extend([
            source_is(&[source::INTEGRITY]),
            is(ecs::EVENT_ACTION, &["created", "modified"]),
            starts(ecs::FILE_PATH, &["/"]),
        ]),
        // Wardeon's own: what names something on one of the hub's lists.
        "threat_list" => tests.push(Expr::Test(
            Field::Named(ecs::THREAT_LIST.to_owned()),
            Check::Exists,
        )),
        // And what an account or a host does for the first time.
        "first_time" => tests.push(Expr::Test(
            Field::Named("wardeon.first".to_owned()),
            Check::Exists,
        )),
        "webserver" => tests.push(source_is(&[decode::WEB_ACCESS])),
        // What a sensor lets through, a firewall behind it may still stop.
        "firewall" => tests.extend([passed_or_not(), Expr::Not(Box::new(from_any(SENSORS)))]),
        // Wardeon's own: a device of any maker, and a sensor of any.
        "network_device" => tests.push(from_any(DEVICES)),
        "network_sensor" => tests.push(from_any(SENSORS)),
        other => {
            return err(
                l.line,
                format!("no agent collects `{other}` records yet, so this rule cannot run"),
            );
        }
    }
    match service.as_str() {
        "" | "syslog" => {}
        "auth" => tests.push(source_is(AUTH)),
        "cron" => tests.push(source_is(&["cron", "crond"])),
        s => tests.push(source_is(&[s])),
    }
    Ok(tests)
}

/// The field a Sigma rule names, under the name Wardeon's events use. The
/// pairs follow Sigma's own Elastic Common Schema mapping.
pub fn field(name: &str) -> Field {
    let ecs = match name {
        "message" | "Message" => return Field::Message,
        "source" => return Field::Source,
        "log.level" => return Field::Severity,
        "Image" => ecs::PROCESS_EXECUTABLE,
        "CommandLine" => ecs::PROCESS_COMMAND_LINE,
        "CurrentDirectory" => ecs::PROCESS_WORKING_DIRECTORY,
        "ParentImage" => "process.parent.executable",
        "ParentCommandLine" => "process.parent.command_line",
        "ProcessId" => ecs::PROCESS_PID,
        "User" | "user" | "cs-username" => ecs::USER_NAME,
        "TargetFilename" => ecs::FILE_PATH,
        "SourceIp" | "src_ip" | "c-ip" => ecs::SOURCE_IP,
        "SourcePort" | "src_port" => ecs::SOURCE_PORT,
        "DestinationIp" | "dst_ip" => ecs::DESTINATION_IP,
        "DestinationPort" | "dst_port" => ecs::DESTINATION_PORT,
        "DestinationHostname" => "destination.domain",
        "cs-method" => ecs::HTTP_METHOD,
        "cs-uri" | "c-uri" => ecs::URL_ORIGINAL,
        "cs-uri-stem" => ecs::URL_PATH,
        "cs-uri-query" | "c-uri-query" => ecs::URL_QUERY,
        "cs-user-agent" | "c-useragent" => ecs::USER_AGENT,
        "cs-referer" => ecs::HTTP_REFERRER,
        "sc-status" => ecs::HTTP_STATUS,
        "EventID" => ecs::EVENT_CODE,
        // Of firewalls.
        "action" => ecs::EVENT_ACTION,
        "cfgpath" => "fortinet.firewall.cfgpath",
        other => other,
    };
    Field::Named(ecs.to_owned())
}

/// The same where no log source says what the names are of: to count or to
/// group by. Only Windows calls things `LikeThis`.
fn counted(name: &str) -> Field {
    match field(name) {
        Field::Named(n) if n == name && name.starts_with(|c: char| c.is_ascii_uppercase()) => {
            match windows::named(name) {
                Named::One(f) | Named::Either(f, _) => f,
                Named::Account => Field::Named(ecs::USER_NAME.to_owned()),
            }
        }
        f => f,
    }
}

fn detection(d: &Node, budget: &mut usize, names: Names) -> Res<Expr> {
    let mut parts = Vec::new();
    let mut condition = None;
    for (k, v) in entries(d)? {
        match k.as_str() {
            "condition" => condition = Some(v),
            "timeframe" => {
                return err(
                    v.line,
                    "`timeframe` was replaced by correlation rules in Sigma 2; use one",
                );
            }
            _ => parts.push((k.as_str(), selection(v, budget, names)?)),
        }
    }
    let Some(c) = condition else {
        return err(d.line, "the detection has no `condition`");
    };
    let Some(text) = c.text() else {
        return err(c.line, "`condition` must be one line of text");
    };
    Condition::parse(text, c.line, &parts, MAX_TESTS)
}

/// A search identifier: a mapping (all of its fields), a list of mappings
/// (any of them) or a list of keywords (any of them).
fn selection(n: &Node, budget: &mut usize, names: Names) -> Res<Expr> {
    match &n.kind {
        Kind::Map(m) => {
            let mut all = Vec::new();
            for (k, v) in m {
                all.push(item(k, v, budget, names)?);
            }
            if all.is_empty() {
                return err(n.line, "this selection is empty");
            }
            Ok(Expr::And(all))
        }
        Kind::Seq(items) => {
            let mut any = Vec::new();
            for i in items {
                any.push(match &i.kind {
                    Kind::Map(_) => selection(i, budget, names)?,
                    _ => item("", i, budget, names)?,
                });
            }
            if any.is_empty() {
                return err(n.line, "this selection is empty");
            }
            Ok(Expr::Or(any))
        }
        Kind::Scalar(_) => item("", n, budget, names),
        Kind::Null => err(n.line, "this selection is empty"),
    }
}

/// What the modifiers after a field's name ask for.
#[derive(Default)]
struct Mods {
    all: bool,
    cased: bool,
    neq: bool,
    windash: bool,
    before: bool,
    after: bool,
    kind: Option<How>,
    flags: String,
}

#[derive(Clone, Copy, PartialEq)]
enum How {
    Regex,
    Cidr,
    Exists,
    Compare(Order),
}

fn modifiers(line: u32, list: &[&str]) -> Res<Mods> {
    let mut m = Mods::default();
    for &name in list {
        let kind = match name {
            "re" => How::Regex,
            "cidr" => How::Cidr,
            "exists" => How::Exists,
            "lt" => How::Compare(Order::Lt),
            "lte" => How::Compare(Order::Le),
            "gt" => How::Compare(Order::Gt),
            "gte" => How::Compare(Order::Ge),
            _ => {
                match name {
                    "all" => m.all = true,
                    "neq" => m.neq = true,
                    "cased" => m.cased = true,
                    "windash" => m.windash = true,
                    "contains" => (m.before, m.after) = (true, true),
                    "startswith" => m.after = true,
                    "endswith" => m.before = true,
                    "i" | "m" | "s" if m.kind == Some(How::Regex) => m.flags.push_str(name),
                    "" => return err(line, "a modifier is missing after `|`"),
                    other => {
                        return err(line, format!("the modifier `{other}` is not supported yet"));
                    }
                }
                continue;
            }
        };
        if m.kind.replace(kind).is_some() {
            return err(line, "these modifiers do not work together");
        }
    }
    if m.kind.is_some() && (m.before || m.after || m.windash || m.cased) {
        return err(line, "these modifiers do not work together");
    }
    Ok(m)
}

/// One `field|modifiers: values` entry, or keywords if the name is empty.
fn item(key: &str, v: &Node, budget: &mut usize, names: Names) -> Res<Expr> {
    let mut words = key.split('|');
    let name = words.next().unwrap_or("");
    let mods = modifiers(v.line, &words.collect::<Vec<_>>())?;
    let target = if name.is_empty() {
        if mods.kind.is_some_and(|k| k != How::Regex) {
            return err(v.line, "keywords can only be text or `|re`");
        }
        Named::One(Field::Any)
    } else {
        match names {
            Names::Windows => windows::named(name),
            Names::Audit => audited(name),
            Names::Zeek => seen_by_zeek(name),
            Names::Cloud(log) => of_cloud(log, name),
            Names::Usual => Named::One(field(name)),
        }
    };
    let single = std::slice::from_ref(v);
    let values: &[Node] = match &v.kind {
        Kind::Seq(items) if items.is_empty() => return err(v.line, "the list of values is empty"),
        Kind::Seq(items) => items,
        _ => single,
    };
    let mut tests = Vec::new();
    for value in values {
        *budget = match budget.checked_sub(1) {
            Some(n) => n,
            None => return err(v.line, format!("the rule has more than {MAX_TESTS} values")),
        };
        tests.push(if names == Names::Windows {
            windows_test(&target, value, &mods)?
        } else {
            named_test(&target, value, &mods)?
        });
    }
    let mut e = match (tests.len(), mods.all) {
        (1, _) => tests.pop().unwrap_or(Expr::Or(Vec::new())),
        (_, true) => Expr::And(tests),
        (_, false) => Expr::Or(tests),
    };
    if mods.neq {
        e = Expr::Not(Box::new(e));
    }
    Ok(e)
}

/// The same as [`named_test`], where a value may be what Windows writes for
/// nothing.
fn windows_test(target: &Named, v: &Node, mods: &Mods) -> Res<Expr> {
    let plain = mods.kind.is_none() && !mods.before && !mods.after;
    let nothing = plain && v.text().is_some_and(windows::is_nothing);
    if nothing && *target != Named::One(Field::Any) {
        let none = Node {
            line: v.line,
            kind: Kind::Null,
        };
        return named_test(target, &none, mods);
    }
    named_test(target, v, mods)
}

/// What `v` asks of a field that may have one of several names.
fn named_test(target: &Named, v: &Node, mods: &Mods) -> Res<Expr> {
    match target {
        Named::One(f) => test(f, v, mods),
        Named::Either(a, b) => {
            let (a, b) = (test(a, v, mods)?, test(b, v, mods)?);
            // That something is not there is so of both.
            Ok(if matches!(a, Expr::Not(_)) {
                Expr::And(vec![a, b])
            } else {
                Expr::Or(vec![a, b])
            })
        }
        Named::Account => account_test(v, mods),
    }
}

/// What `v` asks of an account, which the agent keeps as a name and the
/// domain it is in.
fn account_test(v: &Node, mods: &Mods) -> Res<Expr> {
    let name = Field::Named(ecs::USER_NAME.to_owned());
    let domain = Field::Named(ecs::USER_DOMAIN.to_owned());
    let (Some(text), None | Some(How::Regex)) = (v.text(), mods.kind) else {
        return test(&name, v, mods);
    };
    let both = text.rsplit_once('\\').filter(|_| mods.kind.is_none());
    let Some((of, who)) = both else {
        let own = test(&name, v, mods)?;
        // It may be in either, unless it has to be at the end.
        return Ok(if mods.after || mods.kind.is_some() {
            Expr::Or(vec![own, test(&domain, v, mods)?])
        } else {
            own
        });
    };
    let part = |text: &str| Node {
        line: v.line,
        kind: Kind::Scalar(text.trim_end_matches('\\').to_owned()),
    };
    let only = |before, after| Mods {
        cased: mods.cased,
        before,
        after,
        ..Mods::default()
    };
    Ok(Expr::And(vec![
        test(&domain, &part(of), &only(mods.before, false))?,
        test(&name, &part(who), &only(false, mods.after))?,
    ]))
}

fn test(target: &Field, v: &Node, mods: &Mods) -> Res<Expr> {
    let check = |c| Expr::Test(target.clone(), c);
    let text = match &v.kind {
        Kind::Scalar(s) => s.as_str(),
        Kind::Null if mods.kind.is_none() && *target != Field::Any => {
            return Ok(Expr::Not(Box::new(check(Check::Exists))));
        }
        _ => return err(v.line, "expected text or a number here"),
    };
    match mods.kind {
        Some(How::Exists) => {
            let there = check(Check::Exists);
            return Ok(if boolean(v)? {
                there
            } else {
                Expr::Not(Box::new(there))
            });
        }
        Some(How::Compare(o)) => {
            if text.parse::<f64>().is_err() {
                return err(v.line, format!("`{text}` is not a number"));
            }
            return Ok(check(Check::Compare(o, text.to_owned())));
        }
        Some(How::Cidr) => {
            let (addr, bits) = cidr(text).ok_or_else(|| yaml::Error {
                line: v.line,
                what: format!("`{text}` is not a network such as 10.0.0.0/8"),
            })?;
            return Ok(check(Check::Cidr(addr, bits)));
        }
        Some(How::Regex) => {
            let re = if mods.flags.is_empty() {
                text.to_owned()
            } else {
                format!("(?{}){text}", mods.flags)
            };
            if let Err(e) = kinex::Regex::new(&re) {
                return err(
                    v.line,
                    format!("the regular expression cannot be used: {e}"),
                );
            }
            return Ok(check(Check::Regex(re)));
        }
        None => {}
    }
    let keyword = *target == Field::Any;
    let mut variants = vec![text.to_owned()];
    if mods.windash {
        for dash in ["/", "–", "—", "―"] {
            variants.push(swap_dashes(text, dash));
        }
        variants.dedup();
    }
    let mut any = Vec::new();
    for t in &variants {
        let mut parts = Pattern::split(t);
        if mods.before || keyword {
            parts.insert(0, Part::Any);
        }
        if mods.after || keyword {
            parts.push(Part::Any);
        }
        match Pattern::new(parts, mods.cased) {
            Ok(Some(p)) => any.push(check(Check::Text(p))),
            // `*` alone: the field is there with any value.
            Ok(None) => return Ok(check(Check::Exists)),
            Err(what) => return err(v.line, what),
        }
    }
    Ok(match any.len() {
        1 => any.pop().unwrap_or(Expr::Or(Vec::new())),
        _ => Expr::Or(any),
    })
}

/// `text` with each dash that starts a flag replaced.
fn swap_dashes(text: &str, dash: &str) -> String {
    let mut out = String::with_capacity(text.len() + 4);
    let mut start = true;
    for c in text.chars() {
        if c == '-' && start {
            out.push_str(dash);
        } else {
            out.push(c);
        }
        start = c == ' ';
    }
    out
}

fn correlation(c: &Node, d: &Node) -> Res<Correlation> {
    for (k, v) in entries(c)? {
        if !matches!(
            k.as_str(),
            "type" | "rules" | "group-by" | "timespan" | "condition" | "generate"
        ) {
            return err(
                v.line,
                format!("`{k}` in a correlation is not supported yet"),
            );
        }
    }
    let rules = strings(c, "rules")?;
    if rules.is_empty() || rules.len() > MAX_JOINED {
        return err(
            c.line,
            format!("a correlation follows from 1 to {MAX_JOINED} rules"),
        );
    }
    let Some(t) = c.get("timespan") else {
        return err(c.line, "the correlation has no `timespan`");
    };
    let kind = string(c, "type")?;
    let counting = match kind.as_str() {
        "event_count" => Counting::Events(at_least(c)?),
        "value_count" => {
            let name = c
                .get("condition")
                .map(|n| string(n, "field"))
                .transpose()?
                .unwrap_or_default();
            if name.is_empty() {
                return err(c.line, "`value_count` needs a `field` in its condition");
            }
            Counting::Values(at_least(c)?, counted(&name))
        }
        "temporal" => Counting::Together,
        "temporal_ordered" => Counting::InOrder,
        other => {
            return err(
                c.line,
                format!("the correlation type `{other}` is not supported yet"),
            );
        }
    };
    if matches!(counting, Counting::Together | Counting::InOrder) && rules.len() < 2 {
        return err(c.line, "a temporal correlation joins at least 2 rules");
    }
    let generate = match c.get("generate").or_else(|| d.get("generate")) {
        Some(g) => boolean(g)?,
        None => false,
    };
    Ok(Correlation {
        rules,
        group_by: group_by(c)?,
        span_nanos: span(t)?,
        counting,
        generate,
    })
}

/// A correlation's `condition: {gte: n}` or `{gt: n}`.
fn at_least(c: &Node) -> Res<u32> {
    let Some(cond) = c.get("condition") else {
        return err(c.line, "the correlation has no `condition`");
    };
    let mut want = None;
    for (k, v) in entries(cond)? {
        let n = v.text().and_then(|t| t.parse::<u64>().ok());
        match (k.as_str(), n) {
            ("field", _) => {}
            ("gte", Some(n)) => want = Some(n),
            ("gt", Some(n)) => want = n.checked_add(1),
            ("gte" | "gt", None) => return err(v.line, "expected a whole number"),
            _ => {
                return err(
                    v.line,
                    format!("only `gte` and `gt` are supported in a correlation, not `{k}`"),
                );
            }
        }
    }
    match want {
        Some(n) if (1..=MAX_COUNT).contains(&n) => Ok(u32::try_from(n).unwrap_or(1)),
        _ => err(
            cond.line,
            format!("a correlation counts from 1 to {MAX_COUNT}"),
        ),
    }
}

fn depth(e: &Expr) -> usize {
    match e {
        Expr::And(v) | Expr::Or(v) => 1 + v.iter().map(depth).max().unwrap_or(0),
        Expr::Not(e) => 1 + depth(e),
        Expr::Test(..) => 1,
    }
}

/// How many tests `e` holds.
fn size(e: &Expr) -> usize {
    match e {
        Expr::And(v) | Expr::Or(v) => v.iter().map(size).sum::<usize>().max(1),
        Expr::Not(e) => size(e),
        Expr::Test(..) => 1,
    }
}

/// Reads a condition such as `selection and not 1 of filter*`.
struct Condition<'a> {
    tokens: Vec<&'a str>,
    at: usize,
    line: u32,
    names: &'a [(&'a str, Expr)],
    /// Tests the condition may still copy in: naming a large selection many
    /// times must not multiply it without bound.
    left: usize,
}

impl<'a> Condition<'a> {
    fn parse(text: &'a str, line: u32, names: &'a [(&'a str, Expr)], left: usize) -> Res<Expr> {
        let mut tokens = Vec::new();
        let mut rest = text.trim_start();
        while !rest.is_empty() {
            let end = if rest.starts_with(['(', ')']) {
                1
            } else {
                rest.find(|c: char| c.is_whitespace() || c == '(' || c == ')')
                    .unwrap_or(rest.len())
            };
            let (word, tail) = rest.split_at_checked(end).unwrap_or((rest, ""));
            if word == "|" || word.starts_with('|') {
                return err(
                    line,
                    "aggregations after `|` were replaced by correlation rules in Sigma 2; use one",
                );
            }
            tokens.push(word);
            rest = tail.trim_start();
        }
        let mut c = Condition {
            tokens,
            at: 0,
            line,
            names,
            left,
        };
        let e = c.or(0)?;
        match c.tokens.get(c.at) {
            None => Ok(e),
            Some(t) => err(line, format!("`{t}` was not expected here")),
        }
    }

    fn word(&mut self, w: &str) -> bool {
        let hit = self
            .tokens
            .get(self.at)
            .is_some_and(|t| t.eq_ignore_ascii_case(w));
        if hit {
            self.at += 1;
        }
        hit
    }

    fn or(&mut self, deep: usize) -> Res<Expr> {
        let mut any = vec![self.and(deep)?];
        while self.word("or") {
            any.push(self.and(deep)?);
        }
        Ok(if any.len() == 1 {
            any.pop().unwrap_or(Expr::Or(Vec::new()))
        } else {
            Expr::Or(any)
        })
    }

    fn and(&mut self, deep: usize) -> Res<Expr> {
        let mut all = vec![self.unary(deep)?];
        while self.word("and") {
            all.push(self.unary(deep)?);
        }
        Ok(if all.len() == 1 {
            all.pop().unwrap_or(Expr::And(Vec::new()))
        } else {
            Expr::And(all)
        })
    }

    fn unary(&mut self, deep: usize) -> Res<Expr> {
        if deep > MAX_DEPTH {
            return err(self.line, "the condition is nested too deeply");
        }
        if self.word("not") {
            return Ok(Expr::Not(Box::new(self.unary(deep + 1)?)));
        }
        if self.word("(") {
            let e = self.or(deep + 1)?;
            if !self.word(")") {
                return err(self.line, "a `(` in the condition is never closed");
            }
            return Ok(e);
        }
        let Some(&t) = self.tokens.get(self.at) else {
            return err(self.line, "the condition ends too soon");
        };
        self.at += 1;
        if self.word("of") {
            return self.of(t);
        }
        match self.names.iter().find(|(n, _)| *n == t) {
            Some((_, e)) => self.copy(e),
            None => err(
                self.line,
                format!("the condition names `{t}`, which the detection does not have"),
            ),
        }
    }

    fn copy(&mut self, e: &Expr) -> Res<Expr> {
        match self.left.checked_sub(size(e)) {
            Some(n) => self.left = n,
            None => {
                return err(
                    self.line,
                    format!("the condition comes to more than {MAX_TESTS} tests"),
                );
            }
        }
        Ok(e.clone())
    }

    /// `1 of x*`, `all of x*`, `1 of them` and `all of them`.
    fn of(&mut self, how: &str) -> Res<Expr> {
        let all = match how.to_ascii_lowercase().as_str() {
            "1" | "any" => false,
            "all" => true,
            _ => {
                return err(
                    self.line,
                    format!("only `1 of` and `all of` are supported, not `{how} of`"),
                );
            }
        };
        let Some(&what) = self.tokens.get(self.at) else {
            return err(self.line, "the condition ends too soon");
        };
        self.at += 1;
        let like = Pattern::new(Pattern::split(what), true).map_err(|what| yaml::Error {
            line: self.line,
            what,
        })?;
        let names = self.names;
        let picked = names
            .iter()
            .filter(|(n, _)| {
                if what == "them" {
                    // A name with `_` first is left out of `them`.
                    !n.starts_with('_')
                } else {
                    like.as_ref().is_none_or(|p| p.matches(n))
                }
            })
            .map(|(_, e)| self.copy(e))
            .collect::<Res<Vec<Expr>>>()?;
        if picked.is_empty() {
            return err(
                self.line,
                format!("`{what}` matches nothing in the detection"),
            );
        }
        Ok(if all {
            Expr::And(picked)
        } else {
            Expr::Or(picked)
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::unreachable)]
mod tests {
    use super::*;

    const HEAD: &str = "title: T\nid: I\nlogsource:\n  product: linux\n";

    fn one(text: &str) -> Result<Rule, Error> {
        parse(text).remove(0)
    }

    fn detect(d: &str) -> Result<Rule, Error> {
        one(&format!("{HEAD}detection:\n{d}"))
    }

    #[test]
    fn a_rule_is_read_whole() {
        let r = one(
            "title: Brute force\nid: abc\nname: bf\nlevel: high\ntags: [attack.t1110]\n\
             falsepositives:\n  - A script\nlogsource:\n  product: linux\n  service: sshd\n\
             detection:\n  s:\n    - failed\n  condition: s\nwardeon:\n  group-by: [c-ip]\n\
             \u{20} tests:\n    attack:\n      - source: sshd\n        message: failed {n}\n        repeat: 3\n        every: 2m\n\
             \u{20}   benign:\n      - events:\n          - message: a\n            fields: {x: 1}\n          - message: b\n",
        )
        .unwrap();
        assert_eq!((r.id.as_str(), r.name.as_str()), ("abc", "bf"));
        assert_eq!(r.level, Severity::High);
        assert_eq!(r.group_by, Some(vec![Field::Named("source.ip".into())]));
        let step = r.attack.first().and_then(|c| c.first()).unwrap();
        assert_eq!((step.repeat, step.every_nanos), (3, 120_000_000_000));
        assert_eq!(r.benign.first().map(Vec::len), Some(2));
    }

    #[test]
    fn what_cannot_run_is_refused_by_name() {
        for (text, want) in [
            (
                "  s:\n    a|base64offset: x\n  condition: s",
                "base64offset",
            ),
            (
                "  s:\n    a|contains|re: x\n  condition: s",
                "work together",
            ),
            (
                "  s:\n    a|re: '(?=x)'\n  condition: s",
                "regular expression",
            ),
            ("  s:\n    a|gte: x\n  condition: s", "not a number"),
            (
                "  s:\n    a|cidr: 10.0.0.0/33\n  condition: s",
                "not a network",
            ),
            (
                "  s:\n    a: x\n  condition: s | count() > 5",
                "correlation rules",
            ),
            (
                "  s:\n    a: x\n  timeframe: 5m\n  condition: s",
                "correlation rules",
            ),
            ("  s:\n    a: x\n  condition: s and t", "`t`"),
            ("  s:\n    a: x\n  condition: 1 of t*", "`t*`"),
            ("  s:\n    a: x\n  condition: 2 of s*", "`2 of`"),
            ("  s:\n    a: x\n  condition: (s", "never closed"),
            ("  s:\n    a: x\n  condition: s s", "`s` was not expected"),
            ("  s:\n    a: x\n  condition: s and", "ends too soon"),
            ("  s:\n    a: x", "no `condition`"),
            ("  s: {}\n  condition: s", "empty"),
            ("  s:\n    a: []\n  condition: s", "empty"),
        ] {
            let e = detect(text).unwrap_err();
            assert!(e.what.contains(want), "{text}\n{e}");
            assert_eq!((e.id.as_str(), e.title.as_str()), ("I", "T"));
        }
        for (log, want) in [
            ("product: macos", "`macos`"),
            ("product: docker\n  service: nosuch", "without services"),
            ("product: netflow\n  category: dns", "without services"),
            ("product: aws\n  service: nosuch", "`nosuch`"),
            ("product: aws\n  category: dns", "not categories"),
            ("product: zeek\n  service: '../x'", "`../x`"),
            ("product: zeek\n  category: dns", "not categories"),
            ("product: linux\n  category: dns_query", "`dns_query`"),
            ("product: windows\n  service: nosuch", "`nosuch`"),
            ("product: windows\n  category: nosuch", "`nosuch`"),
        ] {
            let rule = format!(
                "title: T\nid: I\nlogsource:\n  {log}\ndetection:\n  s:\n    a: 1\n  condition: s"
            );
            assert!(one(&rule).unwrap_err().what.contains(want), "{log}");
        }
    }

    #[test]
    fn a_condition_cannot_multiply_a_large_selection() {
        let values: Vec<String> = (0..1000).map(|i| format!("x{i}")).collect();
        let d = |cond: &str| {
            detect(&format!(
                "  s:\n    a: [{}]\n  condition: {cond}",
                values.join(",")
            ))
        };
        assert!(d("s and s").is_ok());
        assert!(
            d("s and s and s and s and s")
                .unwrap_err()
                .what
                .contains("tests")
        );
        let deep = format!(
            "  s:\n    a: x\n  condition: {}s{}",
            "(".repeat(60),
            ")".repeat(60)
        );
        assert!(detect(&deep).unwrap_err().what.contains("deeply"));
        let nots = format!("  s:\n    a: x\n  condition: {}s", "not ".repeat(60));
        assert!(detect(&nots).unwrap_err().what.contains("deeply"));
    }

    #[test]
    fn correlations_are_read_and_checked() {
        let c = |body: &str| one(&format!("title: T\nid: I\ncorrelation:\n{body}"));
        let r = c("  type: value_count\n  rules: [a]\n  group-by: [SourceIp, Computer, WorkstationName, mine]\n  timespan: 5m\n  condition:\n    gt: 9\n    field: User\n").unwrap();
        assert_eq!(
            r.body,
            Body::Correlation(Correlation {
                rules: vec!["a".into()],
                group_by: vec![
                    Field::Named("source.ip".into()),
                    Field::Named("host.name".into()),
                    Field::Named("winlog.event_data.WorkstationName".into()),
                    Field::Named("mine".into()),
                ],
                span_nanos: 300_000_000_000,
                counting: Counting::Values(10, Field::Named("user.name".into())),
                generate: false,
            })
        );
        for (body, want) in [
            (
                "  type: event_count\n  rules: [a]\n  timespan: 5m\n  condition: {lte: 3}",
                "`lte`",
            ),
            (
                "  type: event_count\n  rules: [a]\n  timespan: 5m\n  condition: {gte: 5000}",
                "1000",
            ),
            (
                "  type: event_count\n  rules: [a]\n  timespan: 30d\n  condition: {gte: 5}",
                "7 days",
            ),
            (
                "  type: value_count\n  rules: [a]\n  timespan: 5m\n  condition: {gte: 5}",
                "`field`",
            ),
            (
                "  type: temporal\n  rules: [a]\n  timespan: 5m",
                "at least 2",
            ),
            (
                "  type: temporal\n  rules: [a, b]\n  timespan: 5m\n  aliases: {}",
                "`aliases`",
            ),
            (
                "  type: median\n  rules: [a, b]\n  timespan: 5m",
                "`median`",
            ),
        ] {
            let e = c(body).unwrap_err();
            assert!(e.what.contains(want), "{body}\n{e}");
        }
    }

    #[test]
    fn each_rule_is_found_in_its_file() {
        let (a, b) = ("# Ours\ntitle: A\nid: a\n", "title: B\r\nid: b");
        for text in [
            format!("{a}---\n{b}"),
            format!("\u{feff}---\n{a}--- # next\n{b}"),
        ] {
            let all = parse_at(&text);
            let at: Vec<&str> = all
                .iter()
                .map(|(_, r)| text.get(r.clone()).unwrap())
                .collect();
            assert_eq!(at, [a, b]);
        }
    }

    #[test]
    fn one_bad_rule_does_not_take_its_file_with_it() {
        let good = format!("{HEAD}detection:\n  s: [x]\n  condition: s\n");
        let all = parse(&format!("{good}---\ntitle: broken\n---\n{good}"));
        assert_eq!(
            all.iter().map(Result::is_ok).collect::<Vec<_>>(),
            [true, false, true]
        );
    }

    #[test]
    fn dashes_and_slashes_start_a_flag_alike() {
        let r = detect("  s:\n    CommandLine|windash|contains: ' -enc '\n  condition: s").unwrap();
        let Body::Event(e) = &r.body else {
            unreachable!()
        };
        assert_eq!(size(e), 5);
    }

    #[test]
    fn rules_about_the_audit_use_the_names_of_its_records() {
        use crate::windows::tests::hits;
        let mut reader = audit::Reader::new("web-01", &[], wardeon_core::Limits::DEFAULT);
        let mut all = Vec::new();
        let lines = concat!(
            "type=SYSCALL msg=audit(1.000:1): arch=c000003e syscall=59 success=yes ppid=3 pid=4 ",
            "auid=1000 uid=0 tty=pts1 comm=\"chattr\" exe=\"/usr/bin/chattr\" key=\"mine\"\n",
            "type=EXECVE msg=audit(1.000:1): argc=3 a0=\"chattr\" a1=\"-i\" a2=\"/etc/shadow\"\n",
            "type=CWD msg=audit(1.000:1): cwd=\"/root\"\n",
            "type=PROCTITLE msg=audit(1.000:1): proctitle=63\n",
            "type=SYSCALL msg=audit(1.000:2): arch=c000003e syscall=42 success=no exit=-111 pid=5 ",
            "auid=1000 uid=33 comm=\"nc\" exe=\"/usr/bin/nc\" key=(null)\n",
            "type=SOCKADDR msg=audit(1.000:2): saddr=02000050CB0071070000000000000000\n",
            "type=PROCTITLE msg=audit(1.000:2): proctitle=6E63\n",
            "type=SYSCALL msg=audit(1.000:3): arch=c000003e syscall=87 success=yes pid=6 ",
            "auid=1000 uid=0 comm=\"rm\" exe=\"/usr/bin/rm\" key=\"delete\"\n",
            "type=PATH msg=audit(1.000:3): item=0 name=\"/var/log/auth.log\" nametype=DELETE\n",
            "type=PROCTITLE msg=audit(1.000:3): proctitle=726D\n",
            "type=USER_LOGIN msg=audit(1.000:4): pid=7 uid=0 auid=4294967295 ",
            "msg='op=login acct=\"eve\" exe=\"/usr/sbin/sshd\" addr=203.0.113.9 res=failed'\n",
        );
        for line in lines.lines() {
            reader.line(line.as_bytes(), false, |e| all.push(e.clone()));
        }
        assert_eq!(all.len(), 4);
        // The same from something else, which a rule of the audit is not for.
        let mut other = wardeon_core::Event::new(0, "app", wardeon_core::Limits::DEFAULT);
        other.push_field("auditd.data.a1", "-i");
        other.push_field(ecs::EVENT_ACTION, "connected");
        other.push_field(ecs::DESTINATION_PORT, "80");
        all.push(other);
        let audit = "product: linux\n  service: auditd";
        for (selection, want) in [
            ("type: EXECVE", vec![0]),
            ("type: PATH", vec![2]),
            ("type: USER_LOGIN", vec![3]),
            ("a0|contains: chattr", vec![0]),
            ("a1|contains: '-i'", vec![0]),
            ("SYSCALL: connect", vec![1]),
            ("syscall: unlink", vec![2]),
            ("success: 'yes'", vec![0, 2]),
            ("exit: -111", vec![1]),
            ("res: failed", vec![3]),
            ("key: mine", vec![0]),
            ("name|startswith: /var/log/", vec![2]),
            ("nametype: DELETE", vec![2]),
            ("exe|endswith: /nc", vec![1]),
            ("comm: rm", vec![2]),
            ("cwd: /root", vec![0]),
            ("tty: pts1", vec![0]),
            ("pid: 5", vec![1]),
            ("ppid: 3", vec![0]),
            ("uid: 33", vec![1]),
            ("auid: 1000", vec![0, 1, 2]),
            ("acct: eve", vec![3]),
            ("addr: 203.0.113.9", vec![3]),
            ("proctitle|contains: /etc/shadow", vec![0]),
            // And those Sigma has for any program.
            ("Image: /usr/bin/rm", vec![2]),
            ("CommandLine|contains: chattr", vec![0]),
            ("DestinationPort: 80", vec![1]),
        ] {
            assert_eq!(hits(audit, selection, &all), want, "{selection}");
        }
        let network = "product: linux\n  category: network_connection";
        assert_eq!(hits(network, "DestinationPort: 80", &all), [1]);
    }

    /// And rules for AWS use those of AWS.
    #[test]
    fn rules_for_aws_find_what_they_name() {
        use crate::windows::tests::hits;
        let logs = [
            (
                decode::CLOUDTRAIL,
                r#"{"eventName":"ConsoleLogin","eventSource":"signin.amazonaws.com","awsRegion":"us-east-1","sourceIPAddress":"203.0.113.7","userAgent":"curl/8","errorMessage":"Failed authentication","userIdentity":{"type":"IAMUser","userName":"ann","arn":"arn:aws:iam::1:user/ann"},"additionalEventData":{"MFAUsed":"No"},"responseElements":{"ConsoleLogin":"Failure"}}"#,
            ),
            (
                decode::CLOUDTRAIL,
                r#"{"eventName":"ListKeys","eventSource":"kms.amazonaws.com","sourceIPAddress":"backup.amazonaws.com","errorCode":"AccessDenied","userIdentity":{"type":"AssumedRole","arn":"arn:aws:sts::1:assumed-role/app/i-1","sessionContext":{"sessionIssuer":{"userName":"app"}}},"requestParameters":{"limit":5},"recipientAccountId":"111122223333"}"#,
            ),
            (
                decode::GUARDDUTY,
                r#"{"type":"Recon:EC2/Portscan","severity":5,"title":"i-1 searches","region":"eu-west-1","service":{"action":{"networkConnectionAction":{"remoteIpDetails":{"ipAddressV4":"203.0.113.7"}}}}}"#,
            ),
            // The same names from something that is not AWS.
            (
                "file",
                r#"{"eventName":"ConsoleLogin","type":"Recon:EC2/Portscan","severity":5}"#,
            ),
        ];
        let mut spare = decode::Spare::default();
        let all = logs.map(|(source, l)| {
            let mut e = wardeon_core::Event::new(0, source, wardeon_core::Limits::DEFAULT);
            e.set_message(l);
            decode::decode(&mut e, &mut spare);
            e
        });
        for (service, selection, want) in [
            ("cloudtrail", "eventName: ConsoleLogin", vec![0]),
            ("cloudtrail", "eventSource: kms.amazonaws.com", vec![1]),
            ("cloudtrail", "sourceIPAddress: 203.0.113.7", vec![0]),
            (
                "cloudtrail",
                "sourceIPAddress|endswith: .amazonaws.com",
                vec![1],
            ),
            ("cloudtrail", "userAgent|startswith: curl", vec![0]),
            ("cloudtrail", "errorCode: AccessDenied", vec![1]),
            ("cloudtrail", "errorMessage|contains: Failed", vec![0]),
            ("cloudtrail", "userIdentity.userName: ann", vec![0]),
            ("cloudtrail", "userIdentity.type: AssumedRole", vec![1]),
            (
                "cloudtrail",
                "userIdentity.sessionContext.sessionIssuer.userName: app",
                vec![1],
            ),
            ("cloudtrail", "additionalEventData.MFAUsed: 'No'", vec![0]),
            (
                "cloudtrail",
                "responseElements.ConsoleLogin: Failure",
                vec![0],
            ),
            ("cloudtrail", "requestParameters.limit: 5", vec![1]),
            ("cloudtrail", "recipientAccountId: '111122223333'", vec![1]),
            ("guardduty", "type|startswith: Recon", vec![2]),
            ("guardduty", "severity|gte: 5", vec![2]),
            ("guardduty", "title|contains: searches", vec![2]),
            ("guardduty", "region: eu-west-1", vec![2]),
        ] {
            let of = format!("product: aws\n  service: {service}");
            assert_eq!(hits(&of, selection, &all), want, "{selection}");
        }
    }

    /// Rules for Zeek use its own names, whatever those became here.
    #[test]
    fn rules_for_zeek_find_what_they_name() {
        use crate::windows::tests::hits;
        let logs = [
            r#"{"_path":"conn","ts":1,"uid":"C1","id.orig_h":"10.0.0.5","id.orig_p":5,"id.resp_h":"192.0.2.1","id.resp_p":443,"proto":"tcp","service":"ssl","orig_bytes":517,"resp_bytes":4096,"conn_state":"SF"}"#,
            r#"{"_path":"dns","ts":1,"uid":"C2","id.orig_h":"10.0.0.5","id.orig_p":6,"id.resp_h":"10.0.0.1","id.resp_p":53,"proto":"udp","query":"bad.example","qtype_name":"TXT","answers":["a","b"]}"#,
            r#"{"_path":"http","ts":1,"uid":"C3","id.orig_h":"10.0.0.5","id.orig_p":7,"id.resp_h":"192.0.2.1","id.resp_p":80,"method":"GET","host":"shop.example","uri":"/a?b=c","referrer":"http://x.example/","user_agent":"curl/8","username":"ann","status_code":200,"response_body_len":5}"#,
            r#"{"_path":"kerberos","ts":1,"uid":"C4","id.orig_h":"10.0.0.5","id.orig_p":8,"id.resp_h":"10.0.0.2","id.resp_p":88,"request_type":"TGS","service":"HTTP/a","cipher":"rc4-hmac"}"#,
            r#"{"_path":"smb_files","ts":1,"uid":"C5","id.orig_h":"10.0.0.5","id.orig_p":9,"id.resp_h":"10.0.0.9","id.resp_p":445,"action":"SMB::FILE_OPEN","path":"C$","name":"a.exe"}"#,
            r#"{"_path":"files","ts":1,"fuid":"F1","id.orig_h":"10.0.0.5","id.orig_p":9,"id.resp_h":"10.0.0.9","id.resp_p":80,"source":"HTTP","filename":"b.exe","sha256":"2cf2"}"#,
            r#"{"_path":"ssl","ts":1,"uid":"C6","id.orig_h":"10.0.0.5","id.orig_p":9,"id.resp_h":"192.0.2.1","id.resp_p":443,"server_name":"tls.example"}"#,
            r#"{"_path":"notice","ts":1,"note":"A::B","msg":"said","src":"203.0.113.7","dst":"192.0.2.1"}"#,
            r#"{"_path":"software","ts":1,"host":"10.0.0.8","name":"OpenSSH"}"#,
            // The same names from something that is not Zeek.
            r#"{"query":"bad.example","service":"ssl"}"#,
        ];
        let mut spare = decode::Spare::default();
        let all: Vec<_> = logs
            .iter()
            .map(|l| {
                let mut e = wardeon_core::Event::new(0, "file", wardeon_core::Limits::DEFAULT);
                e.set_message(l);
                decode::decode(&mut e, &mut spare);
                e
            })
            .collect();
        for (selection, want) in [
            ("id.orig_h: 10.0.0.5", vec![0, 1, 2, 3, 4, 5, 6]),
            ("id.orig_p: 5", vec![0]),
            ("id.resp_h: 10.0.0.1", vec![1]),
            ("id.resp_p: 443", vec![0, 6]),
            ("proto: udp", vec![1]),
            ("service: ssl", vec![0]),
            ("service|startswith: HTTP/", vec![3]),
            ("orig_bytes|gte: 517", vec![0]),
            ("resp_bytes: 4096", vec![0]),
            ("query|endswith: .example", vec![1]),
            ("answers|contains: b", vec![1]),
            ("method: GET", vec![2]),
            ("host: shop.example", vec![2]),
            ("host: 10.0.0.8", vec![8]),
            ("uri|contains: 'b=c'", vec![2]),
            ("c-uri|contains: 'b=c'", vec![2]),
            ("referrer|contains: x.example", vec![2]),
            ("user_agent: curl/8", vec![2]),
            ("username: ann", vec![2]),
            ("status_code: 200", vec![2]),
            ("response_body_len: 5", vec![2]),
            ("action: SMB::FILE_OPEN", vec![4]),
            ("path: C$", vec![4]),
            ("name: a.exe", vec![4]),
            ("name: OpenSSH", vec![8]),
            ("filename: b.exe", vec![5]),
            ("sha256: 2cf2", vec![5]),
            ("server_name: tls.example", vec![6]),
            ("note: A::B", vec![7]),
            ("msg: said", vec![7]),
            ("src: 203.0.113.7", vec![7]),
            ("dst: 192.0.2.1", vec![0, 2, 6, 7]),
        ] {
            assert_eq!(hits("product: zeek", selection, &all), want, "{selection}");
        }
        let of = |log| hits(&format!("product: zeek\n  service: {log}"), "uid: C*", &all);
        assert_eq!((of("dns"), of("http")), (vec![1], vec![2]));
        assert!(of("weird").is_empty());
    }
}
