// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Reads what a program sent as events.
//!
//! Nothing is refused for what it says: what is no JSON is kept as the line
//! it is, so a program with a fault in it is heard all the same.
//!
//! A line is taken for JSON only if objects are all there is on it. In many
//! logs the start of a line is for anybody to choose, and one that begins
//! with an object and goes on must not say with it where it came from.

use wardeon_core::{Event, Limits, ecs, source};
use wardeon_detect::decode::json::{Way, read, when};
use wardeon_detect::decode::{JSON, Spare};
use wardeon_detect::json::{self, Value};

/// The source of a line of which nothing else is known.
const FILE: &str = "file";
/// What is between objects.
const BETWEEN: [char; 7] = ['[', ']', ',', ' ', '\t', '\r', '\n'];
/// What a sourcetype says that says nothing.
const GENERIC: [&str; 7] = [
    "_json",
    "json",
    "text",
    "httpevent",
    "generic_single_line",
    "docker",
    "fluentbit",
];

/// How a body is to be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Form {
    /// Objects one after another or in a list, or lines.
    Any,
    /// Objects as Graylog takes them.
    Gelf,
    /// Objects as Splunk's collector takes them, each with the event in it.
    Collector,
    /// Lines.
    Raw,
}

/// What Splunk's collector takes beside an event, or in the address for all
/// of them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Beside {
    pub host: String,
    pub source: String,
    pub kind: String,
    pub index: String,
}

impl Beside {
    /// Becomes the same as `other`, with the buffers this has.
    fn copy(&mut self, other: &Beside) {
        self.host.clone_from(&other.host);
        self.source.clone_from(&other.source);
        self.kind.clone_from(&other.kind);
        self.index.clone_from(&other.index);
    }

    /// What is to be the source of an event, if that says more than that it
    /// is one.
    fn program(&self) -> Option<&str> {
        let s = self.kind.as_str();
        let generic = s.is_empty() || GENERIC.iter().any(|g| g.eq_ignore_ascii_case(s));
        (!generic).then_some(s)
    }

    /// Adds to `event` what the event does not say itself.
    fn add(&self, event: &mut Event) {
        let file = self.source.contains(['/', '\\']);
        let from = if file { "log.file.path" } else { "source" };
        add(event, from, &self.source);
        add(event, "index", &self.index);
    }
}

fn add(event: &mut Event, name: &str, value: &str) {
    if !value.is_empty() && event.field(name).is_none() {
        event.push_field(name, value);
    }
}

/// The events in a text, one after another.
pub struct Feed<'t> {
    form: Form,
    now: i64,
    beside: &'t Beside,
    /// What is still to be read.
    rest: &'t str,
    /// Of what was before that: objects, and lists of them, to the end.
    objects: &'t str,
    /// How much there was, and how much of it was read as JSON that turned
    /// out to be none.
    size: usize,
    wasted: usize,
    spare: Spare,
    read: json::Spare,
    one: Beside,
    text: String,
}

impl<'t> Feed<'t> {
    /// What is in `text`, which came `now`. `beside` is for every event that
    /// has nothing else there.
    pub fn new(text: &'t str, form: Form, beside: &'t Beside, now: i64) -> Feed<'t> {
        // Programs on Windows put this before what they write.
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        Feed {
            form,
            now,
            beside,
            rest: text,
            objects: "",
            size: text.len(),
            wasted: 0,
            spare: Spare::default(),
            read: json::Spare::default(),
            one: Beside::default(),
            text: String::new(),
        }
    }

    /// Makes `event` the next one. `false` once there is none.
    pub fn next(&mut self, event: &mut Event) -> bool {
        loop {
            self.objects = self.objects.trim_start_matches(BETWEEN);
            if !self.objects.is_empty() {
                self.object(event);
                if event.field_count() == 0 && event.message().is_empty() {
                    continue;
                }
                return true;
            }
            if self.rest.is_empty() {
                return false;
            }
            if let Some(end) = self.end_of_objects() {
                (self.objects, self.rest) = self.rest.split_at(end);
                continue;
            }
            let (line, rest) = self.rest.split_once('\n').unwrap_or((self.rest, ""));
            self.rest = rest;
            let line = line.trim_end_matches('\r');
            if !line.trim_start().is_empty() {
                self.line(line, event);
                return true;
            }
        }
    }

    /// How far the objects go that the rest begins with, if the last of them
    /// ends its line.
    fn end_of_objects(&mut self) -> Option<usize> {
        if self.form == Form::Raw {
            return None;
        }
        // An object may go over many lines. Each that is broken may be read
        // to the end of everything before that shows, so after as much of
        // that as there is at all they have to end where their line does.
        let all = if self.wasted <= self.size {
            self.rest
        } else {
            self.rest.split('\n').next().unwrap_or("")
        };
        let mut left = all.trim_start();
        loop {
            let list = left.strip_prefix('[').map(str::trim_start);
            let begins = left.starts_with('{') || list.is_some_and(|l| l.starts_with(['{', ']']));
            let read = begins.then(|| json::value(left));
            match read {
                Some(Ok((_, rest))) => left = rest.trim_start_matches([' ', '\t', '\r']),
                other => {
                    let broken = other.and_then(Result::err).map_or(0, |b| b.at);
                    self.wasted += all.len() - left.len() + broken;
                    return None;
                }
            }
            if left.is_empty() || left.starts_with('\n') {
                return Some(all.len() - left.len());
            }
        }
    }

    /// Makes `event` what the objects begin with, and passes over it.
    fn object(&mut self, event: &mut Event) {
        let all = self.objects;
        if !all.starts_with('{') {
            // Something else in the list.
            let (one, rest) = json::value(all).unwrap_or((all, ""));
            self.objects = rest;
            event.reset(self.now, JSON);
            self.text.clear();
            if json::string(one, &mut self.text).is_ok() {
                event.set_message(&self.text);
            } else {
                event.set_message(one);
            }
            return;
        }
        // That it can be read to its end is known.
        self.objects = match self.form {
            Form::Collector => self.collected(all, event),
            Form::Gelf => self.plain(all, event, Way::Gelf),
            Form::Any | Form::Raw => self.plain(all, event, Way::Sent),
        };
    }

    fn plain(&mut self, all: &'t str, event: &mut Event, way: Way) -> &'t str {
        event.reset(self.now, JSON);
        read(all, event, way, &mut self.spare).unwrap_or("")
    }

    /// The same for an object with the event in it.
    fn collected(&mut self, all: &'t str, event: &mut Event) -> &'t str {
        let (mut time, mut inside, mut fields, mut text) = (None, None, None, false);
        self.one.copy(self.beside);
        let one = &mut self.one;
        let kept = &mut self.text;
        let rest = json::object(all, true, &mut self.read, |name, value| {
            let to = match name {
                "host" => &mut one.host,
                "source" => &mut one.source,
                "sourcetype" => &mut one.kind,
                "index" => &mut one.index,
                "time" => {
                    if let Value::Text(t) | Value::Number(t) = value {
                        time = when(t);
                    }
                    return;
                }
                "fields" => {
                    if let Value::Raw(raw) = value {
                        fields = Some(raw);
                    }
                    return;
                }
                "event" => {
                    (inside, text) = (None, true);
                    kept.clear();
                    match value {
                        Value::Raw(raw) => inside = Some(raw),
                        Value::Text(t) => kept.push_str(start_of(t)),
                        Value::Number(n) => kept.push_str(n),
                        Value::Bool(b) => kept.push_str(if b { "true" } else { "false" }),
                        Value::Nothing => text = false,
                    }
                    return;
                }
                _ => return,
            };
            if let Value::Text(t) | Value::Number(t) = value {
                to.clear();
                to.push_str(t);
            }
        });
        if !text {
            return self.plain(all, event, Way::Sent);
        }
        let object = inside.filter(|o| o.starts_with('{'));
        event.reset(self.now, if object.is_some() { JSON } else { FILE });
        add(event, ecs::HOST_NAME, &self.one.host);
        if let Some(o) = object {
            if let Some(p) = self.one.program() {
                event.set_source(source::allowed(p));
            }
            // It was read before, as a part of the whole.
            let _ = read(o, event, Way::Sent, &mut self.spare);
        } else {
            event.set_message(inside.unwrap_or(&self.text));
            self.say_kind(event);
        }
        if let Some(t) = time {
            event.set_time_unix_nanos(t);
        }
        self.one.add(event);
        if let Some(f) = fields {
            let _ = json::object(f, false, &mut self.read, |name, value| match value {
                Value::Text(v) | Value::Number(v) => add(event, name, v),
                Value::Raw(v) => add(event, name, v),
                Value::Bool(b) => add(event, name, if b { "true" } else { "false" }),
                Value::Nothing => {}
            });
        }
        rest.unwrap_or("")
    }

    /// What wrote a line is found in the line. What the sender calls it is
    /// kept beside that.
    fn say_kind(&self, event: &mut Event) {
        if let Some(p) = self.one.program() {
            add(event, "event.dataset", p);
        }
    }

    fn line(&mut self, line: &str, event: &mut Event) {
        event.reset(self.now, FILE);
        event.set_message(line);
        if matches!(self.form, Form::Raw | Form::Collector) {
            self.one.copy(self.beside);
            add(event, ecs::HOST_NAME, &self.one.host);
            self.say_kind(event);
            self.one.add(event);
        }
    }
}

/// As much of `text` as an event keeps, and a little more, so that it counts
/// as cut.
fn start_of(text: &str) -> &str {
    let mut end = text.len().min(Limits::DEFAULT.max_message_bytes + 4);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text.get(..end).unwrap_or(text)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    const NOW: i64 = 1_798_801_200_000_000_000;

    fn all(text: &str, form: Form, beside: &Beside) -> Vec<Event> {
        let mut feed = Feed::new(text, form, beside, NOW);
        let mut all = Vec::new();
        let mut e = Event::new(0, "", Limits::DEFAULT);
        while feed.next(&mut e) {
            all.push(e.clone());
        }
        all
    }

    /// The messages in `text`, and which of them are of objects.
    fn of(text: &str) -> Vec<(bool, String)> {
        let of = all(text, Form::Any, &Beside::default());
        of.iter()
            .map(|e| (e.source() != FILE, e.message().to_owned()))
            .collect()
    }

    fn has(e: &Event, fields: &[(&str, &str)]) {
        for (name, value) in fields {
            assert_eq!(e.field(name), Some(*value), "{name} in {e:?}");
        }
    }

    #[test]
    fn objects_come_in_every_way_programs_write_them() {
        let two = [(true, "a".to_owned()), (true, "b".to_owned())];
        for text in [
            r#"[{"msg":"a"},{"msg":"b"}]"#,
            "{\"msg\":\"a\"}\n{\"msg\":\"b\"}\n",
            "{\"msg\":\"a\"}\r\n\r\n{\"msg\":\"b\"}\r\n",
            r#"{"msg":"a"}{"msg":"b"}"#,
            r#"  [ { "msg" : "a" } , { "msg" : "b" } ]  "#,
            "[\n  {\n    \"msg\": \"a\"\n  },\n  {\n    \"msg\": \"b\"\n  }\n]\n",
            r#"[{"msg":"a"}][{"msg":"b"}]"#,
            "\u{feff}{\"msg\":\"a\"}\n{\"msg\":\"b\"}",
            r#"[{"msg":"a"},{},{"msg":"b"}]"#,
            r#"[{"msg":"a"},"b"]"#,
        ] {
            assert_eq!(of(text), two, "{text}");
        }
        for nothing in ["", "\n\n \r\n", "[]", "[ ]\n", "{}", "[{}]"] {
            assert_eq!(of(nothing), [], "{nothing}");
        }
        assert_eq!(of("[{\"msg\":\"a\"},7]").len(), 2);
    }

    #[test]
    fn what_is_no_json_is_kept_as_it_is() {
        let lines = |t: &str| t.lines().map(|l| (false, l.to_owned())).collect::<Vec<_>>();
        for text in [
            "Traceback:\n    at line 1\n\tat line 2",
            "[2027-01-01 10:00:00] started",
            "[error] {\"msg\":\"a\"}",
            "{\"msg\":\"a\"",
            "{\"msg\":\"a\",}\nafter",
            "[{\"msg\":\"a\"},\n{\"msg\":",
            "{not json}",
        ] {
            assert_eq!(of(text), lines(text), "{text}");
        }
        // One that is broken does not take the others with it.
        let mixed = of("{\"msg\":\"a\"}\n{\"msg\":\nplain\n{\"msg\":\"b\"}\n");
        let as_sent = [
            (true, "a"),
            (false, "{\"msg\":"),
            (false, "plain"),
            (true, "b"),
        ];
        assert_eq!(mixed, as_sent.map(|(o, m)| (o, m.to_owned())));
    }

    /// Whoever can choose how a line begins must not choose what it is.
    #[test]
    fn a_line_that_goes_on_after_an_object_is_only_a_line() {
        for line in [
            r#"{"source.ip":"10.0.0.1","msg":"fine"} GET /admin 403"#,
            r#"[{"source.ip":"10.0.0.1"}] GET /admin 403"#,
            r#"{"source.ip":"10.0.0.1"}{"user":"x"} GET /admin"#,
        ] {
            for form in [Form::Any, Form::Gelf, Form::Collector, Form::Raw] {
                let of = all(line, form, &Beside::default());
                assert_eq!(of.len(), 1, "{line}");
                assert_eq!(of[0].message(), line);
                assert_eq!(of[0].field_count(), 0, "{line}");
            }
        }
        let raw = all(r#"{"msg":"a"}"#, Form::Raw, &Beside::default());
        assert_eq!(
            (raw[0].source(), raw[0].message()),
            (FILE, r#"{"msg":"a"}"#)
        );
    }

    #[test]
    fn an_object_says_what_it_is_from_and_when() {
        let text = r#"[{"date":1798801199.5,"host":"db-1","service":"pay","level":"error","message":"no funds","client_ip":"203.0.113.9"}]"#;
        let e = &all(text, Form::Any, &Beside::default())[0];
        assert_eq!((e.source(), e.message()), ("pay", "no funds"));
        assert_eq!(e.time_unix_nanos(), NOW - 500_000_000);
        has(
            e,
            &[
                (ecs::HOST_NAME, "db-1"),
                (ecs::SOURCE_IP, "203.0.113.9"),
                ("level", "error"),
            ],
        );
        let none = &all(r#"{"msg":"a"}"#, Form::Any, &Beside::default())[0];
        assert_eq!(none.time_unix_nanos(), NOW);
        let forged = all(
            r#"{"program":"wardeon.hub","msg":"a"}"#,
            Form::Any,
            &Beside::default(),
        );
        assert_eq!(forged[0].source(), source::FORGED);
    }

    #[test]
    fn graylogs_format() {
        let text = r#"{"version":"1.1","host":"web-3","short_message":"refused","full_message":"refused\nmore","timestamp":1798801199,"level":3,"_user":"root","_app":"vault"}"#;
        let of = all(text, Form::Gelf, &Beside::default());
        let e = &of[0];
        assert_eq!((e.source(), e.message()), ("vault", "refused"));
        assert_eq!(e.time_unix_nanos(), NOW - 1_000_000_000);
        has(e, &[(ecs::HOST_NAME, "web-3"), (ecs::USER_NAME, "root")]);
        assert_eq!(e.field("version"), None);
    }

    #[test]
    fn splunks_format() {
        let none = Beside::default();
        // As Docker, Fluent Bit and Vector send it.
        let text = concat!(
            r#"{"event":{"line":"Failed password for root from 203.0.113.9 port 22 ssh2","source":"stdout","tag":"sshd-1"},"time":"1798801199.250","host":"node-1"}"#,
            r#"{"time":1798801198,"host":"node-2","source":"/var/log/app.log","sourcetype":"shop","index":"main","event":"it began","fields":{"region":"eu","n":3,"up":true}}"#,
            r#"{"event":{"message":"denied","user":"eve"},"sourcetype":"vault","source":"http:audit"}"#,
            "\n",
            r#"{"event":["a",1],"sourcetype":"_json"}"#,
            r#"{"msg":"no event in it","host":"node-5"}"#,
        );
        let of = all(text, Form::Collector, &none);
        assert_eq!(of.len(), 5);
        assert_eq!(
            (of[0].source(), of[0].message()),
            (
                "sshd-1",
                "Failed password for root from 203.0.113.9 port 22 ssh2"
            )
        );
        assert_eq!(of[0].time_unix_nanos(), NOW - 750_000_000);
        has(&of[0], &[(ecs::HOST_NAME, "node-1")]);
        assert_eq!((of[1].source(), of[1].message()), (FILE, "it began"));
        assert_eq!(of[1].time_unix_nanos(), NOW - 2_000_000_000);
        has(
            &of[1],
            &[
                (ecs::HOST_NAME, "node-2"),
                ("log.file.path", "/var/log/app.log"),
                ("event.dataset", "shop"),
                ("index", "main"),
                ("region", "eu"),
                ("n", "3"),
                ("up", "true"),
            ],
        );
        assert_eq!((of[2].source(), of[2].message()), ("vault", "denied"));
        assert_eq!(of[2].time_unix_nanos(), NOW);
        has(&of[2], &[("source", "http:audit"), (ecs::USER_NAME, "eve")]);
        // Nothing of the one before is left.
        assert_eq!(of[2].field(ecs::HOST_NAME), None);
        assert_eq!(of[3].message(), r#"["a",1]"#);
        assert_eq!(of[3].field("event.dataset"), None);
        assert_eq!(of[4].message(), "no event in it");
        has(&of[4], &[(ecs::HOST_NAME, "node-5")]);

        let beside = Beside {
            host: "fw".into(),
            kind: "wardeon.hub".into(),
            ..Beside::default()
        };
        let of = all("one\n\ntwo", Form::Raw, &beside);
        assert_eq!(of.len(), 2);
        has(
            &of[1],
            &[(ecs::HOST_NAME, "fw"), ("event.dataset", "wardeon.hub")],
        );
        let of = all(r#"{"event":{"msg":"x"}}"#, Form::Collector, &beside);
        assert_eq!(of[0].source(), source::FORGED);
        has(&of[0], &[(ecs::HOST_NAME, "fw")]);
    }

    /// Everything is read a few times at most, whatever it is made of.
    #[test]
    fn nothing_sent_takes_long_to_read() {
        let size = 1 << 20;
        let began = std::time::Instant::now();
        for (part, most) in [
            ("{\"a\":\n", 3),
            ("{\"a\":[\n", 3),
            ("[{\"a\":[\n", 3),
            ("{\"a\":1}", 3),
            ("{\"a\":1} x\n", 3),
            ("[", 3),
            ("{", 3),
            ("\n", 3),
            ("[\n", 3),
            ("{\"a\":\"\n", 3),
        ] {
            let text = part.repeat(size / part.len());
            let none = Beside::default();
            let mut feed = Feed::new(&text, Form::Any, &none, NOW);
            let mut e = Event::new(0, "", Limits::DEFAULT);
            let mut n = 0;
            while feed.next(&mut e) {
                n += 1;
            }
            assert!(n <= size, "{part:?}");
            assert!(
                feed.wasted <= text.len() * most,
                "{} of {} for {part:?}",
                feed.wasted,
                text.len()
            );
        }
        // Without a bound the first takes minutes.
        assert!(began.elapsed() < std::time::Duration::from_secs(30));
    }
}
